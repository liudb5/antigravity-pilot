"""Single-use handoff for a submitted desktop turn whose model is already locked.

The hook only stops the original request after observing the desktop queue
in that same chat or parking an inaccessible, verified desktop upgrade.
No task text is copied to the handoff or sent twice.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from hooks import desktop_router as dr
from hooks.config import atomic_write_json, file_lock, load_config
from hooks.routing import EFFORT_LABELS, desktop_models_for_tier, effective_account_tier
from hooks.transcript_tail import is_verified_main_session_transcript_file, read_transcript_tail

MODELS = {
    "gemini-helium": "Gemini Helium",
    "gemini-4-hydrogen": "Gemini Hydrogen",
    "gemini-4-neon": "Gemini Neon",
    "gemini-4-carbon": "Gemini Carbon",
    "gemini-4-argon": "Gemini Argon",
}
SUPPORTED_TIERS = {
    "gemini-helium": ("low", "medium", "high", "xhigh"),
    "gemini-4-hydrogen": ("low", "medium", "high", "xhigh"),
    "gemini-4-neon": ("low", "medium", "high", "xhigh"),
    "gemini-4-carbon": ("low", "medium", "high"),
    "gemini-4-argon": ("low", "medium", "high"),
}
MODEL_IDS = {name: key for key, name in MODELS.items()}
PREFIX = "【AGY 自动选档 · "
PROMPT = "】" + dr.desktop_ax._CONTROL
MARK = "AGY Pilot · "
READY = ".submit-ready"
SLOT = ".submit-turn"
LOCK = ".submit-lock"
TTL = 55
TRANSIENT = (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError)


def target_level(text, model, step):
    if type(step) is not int or step < 0 or not isinstance(model, str) or not isinstance(text, str):
        return None
    family, _, tier = model.rpartition("-")
    if family not in MODELS or tier not in SUPPORTED_TIERS[family] or text.startswith(PREFIX):
        return None
    current = MODELS[family] + " " + EFFORT_LABELS[tier]
    level = dr.route_level(text, current, ("existing" if step else "new",))
    return level if level != tier else None


def _target_model(text, model, step, level, *, account_tier="free"):
    family, _, tier = model.rpartition("-")
    current = MODELS[family] + " " + EFFORT_LABELS[tier]
    selected, _ = dr.selection(text, current, ("existing" if step else "new",), level, account_tier=account_tier)
    return MODEL_IDS[selected] + "-" + level


def _job_selection(job, *, account_tier="free"):
    if "model" not in job:
        # Legacy held jobs only carried the effort. New dispatches still
        # require a full matching model ID in before().
        return desktop_models_for_tier(job.get("tier", account_tier))[job["level"]]
    family, _, tier = job["model"].rpartition("-")
    if tier != job["level"] or family not in MODELS or tier not in SUPPORTED_TIERS[family]:
        raise ValueError("inconsistent target")
    return MODELS[family], EFFORT_LABELS[tier]


def _reuse_for_brief_answer(job, current, text, rows, *, account_tier="free"):
    """Allow same-family xhigh reuse on warm cache when switching families, never lowering effort."""
    cur_family, _, cur_tier = str(current or "").rpartition("-")
    job_family, _, job_tier = str(job.get("model") or "").rpartition("-")
    default_family = desktop_models_for_tier(job.get("tier", account_tier))["xhigh"][0]
    if (job_tier != "xhigh" or not job["step"]
            or job_family != cur_family or job_family not in ("gemini-helium", "gemini-4-hydrogen")
            or job["model"] == MODEL_IDS[default_family] + "-xhigh"
            or cur_tier not in ("medium", "high")
            or not re.search(r"举例|反例|解释|说明|比较|取舍|权衡|\b(?:explain|compare|example|trade-?offs?)\b", text, re.I)
            or dr._FULL_REASONING.search(text)):
        return False
    # A previous response in another chat, after a tool, or before a failed
    # turn cannot establish a cache hit on this exact conversation boundary.
    prior = next((r for r in reversed(rows) if r.get("step_index") == job["step"] - 1), {})
    cached = prior.get("cache_read_tokens")
    return (prior.get("type") == "PLANNER_RESPONSE" and prior.get("source") == "MODEL"
            and prior.get("status") == "DONE" and prior.get("model") == current
            and not prior.get("tool_calls") and type(cached) is int and cached >= 16384)


def _text(row):
    if (row.get("type"), row.get("source"), row.get("status")) != ("USER_INPUT", "USER_EXPLICIT", "DONE"):
        return None
    body = row.get("content") or ""
    match = re.fullmatch(r"<USER_REQUEST>\n(.*?)\n</USER_REQUEST>(?:\n<ADDITIONAL_METADATA(?:/>|>.*))?", body, re.S)
    if not match or not match[1].strip() or "</USER_REQUEST>" in match[1]:
        return None
    return match[1]


def pending_text(records, step, marker):
    """Only a contiguous, unexecuted user turn ending in our SDK marker may resume."""
    if type(step) is not int or step < 0 or not marker:
        return None
    start = next((i for i, r in enumerate(records) if r.get("step_index") == step), None)
    if start is None or start + 1 >= len(records):
        return None
    tail = records[start:]
    for i, r in enumerate(tail):
        if type(r.get("step_index")) is not int or r["step_index"] != step + i:
            return None
        if i and (r.get("type"), r.get("source"), r.get("status")) != ("SYSTEM_MESSAGE", "SYSTEM_SDK", "DONE"):
            return None
    if marker not in (tail[-1].get("content") or "") or sum(
            (r.get("content") or "").count(marker) for r in tail) != 1:
        return None
    return _text(tail[0])


def _read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2048:
        return {}
    obj = json.loads(path.read_text(encoding="utf-8"))
    return obj if isinstance(obj, dict) else {}


def _log(cid):
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", cid):
        raise ValueError("invalid conversation")
    return Path.home()/".gemini"/"antigravity"/"brain"/cid/".system_generated"/"logs"/"transcript_full.jsonl"


def _records(job):
    path = _log(job["cid"])
    if path.resolve() != path or is_verified_main_session_transcript_file(path) != path:
        return []
    before = path.stat()
    if before.st_ino != job["ino"] or before.st_dev != job["dev"] or before.st_size < job["size"]:
        return []
    rows = read_transcript_tail(path, max_bytes=256 * 1024)
    after = path.stat()
    if (after.st_ino, after.st_size, after.st_mtime_ns) != (before.st_ino, before.st_size, before.st_mtime_ns):
        return []
    return rows


def _marker(job):
    return MARK + dr.MODELS[job["level"]][1] + "档 · " + job["token"]


def _command(job):
    return PREFIX + job["token"] + PROMPT


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _verified(job, rows):
    text = pending_text(rows, job["step"], _marker(job))
    return text if text and _digest(text) == job["digest"] else None


def _screen(target, query, *, timeout=5, capture=False):
    view = dict(dr.VIEW, query=dr.QUERY + "|AXLink|" + query, since=None, timeout_ms=3200,
                include_screenshot=capture)
    return dr.controls(dr.driver("get_window_state", **target, **view, timeout=timeout), target)


def _bound(items, cid, value):
    context = dr.conversation(items)
    def same_title(label):
        if label == context[1]:
            return True
        # The desktop clips the provisional header and sidebar at different
        # lengths. Each must derive from the exact, independently visible body.
        return all(isinstance(title, str) and title.endswith("...") and len(title) >= 43
                   and value.startswith(title[:-3]) for title in (label, context[1]))

    return bool(context and context[0] == "existing" and context[2]
                and any(e.get("role") == "AXLink" and e.get("in_web_content")
                        and (e.get("url") or "").endswith("/c/" + cid) and same_title(e.get("label"))
                        for e in items)
                and sum(e.get("role") == "AXStaticText" and e.get("in_web_content") is True
                        and e.get("value") == value for e in items) == 1)


def _fresh(job):
    return 0 <= time.time() - job.get("at", 0) < TTL


def _visible_request(target, cid, text, *, frame=None):
    # A new desktop chat can show the draft, then a provisional sidebar
    # title, then the actual header. Only accept a complete matching frame.
    deadline = time.monotonic() + 1.8
    for attempt in range(6):
        if attempt:
            time.sleep(.05)
        left = deadline - time.monotonic()
        if left < .25:
            return False
        query = next((line[:16] for line in text.splitlines() if line.strip()), "")
        items = _screen(target, query, timeout=min(left, 3.5))
        if _bound(items, cid, text):
            if frame is not None:
                frame.extend(items)
            return True
        context = dr.conversation(items)
        if context and context[0] == "existing" and any(
                e.get("role") == "AXLink" and e.get("in_web_content") and e.get("label") == context[1]
                and "/c/" in (e.get("url") or "") for e in items
        ) and not any(e.get("value") == text for e in items):
            return False
    return False


def _opening_token(items, original):
    """Only reuse the just-verified picker, never a draft or a manually opened menu."""
    picker = dr.unique(items, "AXPopUpButton", dr.PICKER, prefix=True)
    box = dr.unique(items, "AXTextArea", "消息输入框")
    if not picker or not box or box.get("value") or any(
            e.get("role") == "AXGroup" and (e.get("label") or "").startswith(dr.PICKER)
            or e.get("label") == "发送消息" for e in items):
        return None
    name = re.split(r"[.。] ?适用于 /btw ", picker["label"][len(dr.PICKER):], maxsplit=1)[0]
    token = picker.get("element_token")
    if name == original and isinstance(token, str) and re.fullmatch(r"s[\da-fA-F]+:\d+", token):
        return token
    return None


def _desktop_pid():
    """Only the desktop language server can originate a deferred upgrade."""
    pid = os.getppid()
    for _ in range(5):
        if pid <= 1:
            break
        line = subprocess.check_output(
            ["/bin/ps", "-p", str(pid), "-o", "ppid=,comm="], text=True, timeout=.35,
            stderr=subprocess.DEVNULL).strip().split(None, 1)
        if len(line) != 2:
            break
        pid = int(line[0])
        if line[1].endswith("/Antigravity.app/Contents/Resources/bin/language_server"):
            return pid if dr.is_desktop(pid) else None
    return None


def _reject():
    return {"terminationBehavior": "terminate", "injectSteps": [
        {"errorMessage": {"userMessage": "自动选档已取消，原会话或模型无法确认。"}}]}


def before(payload, config, data, path, user_rows, previous):
    """Return a hook response to hold, original prompt to resume, or None to pass."""
    text = payload.get("lastUserInput") or ""
    control = text.startswith(PREFIX) and text.endswith(PROMPT)
    if payload.get("invocationNum") != 0:
        return None
    try:
        if not (sys.platform == "darwin" and config.get("desktopSubmitRouting")
                and config.get("autoModelRouting") and config.get("desktopMainRouting")
                and config.get("routingMode") != "guard_only" and not (data/".pause-main-picker").exists()
                and path and path == _log(payload["conversationId"])):
            return _reject() if control else None
        cid = payload["conversationId"]
        model = payload.get("modelName")
        if control:
            if not user_rows:
                return _reject()
            step = user_rows[-1][0]
            with file_lock(data/LOCK):
                job = _read(data/SLOT)
                if not (_fresh(job) and job["cid"] == cid and job["phase"] == "dispatch"
                        and _command(job) == text and job["model"] == model and len(user_rows) >= 2
                        and user_rows[-2][0] == job["step"]):
                    return _reject()
                rows = _records(job)
                if not rows or rows[-1]["step_index"] != step or _text(rows[-1]) != text:
                    return _reject()
                task = _verified(job, rows[:-1])
                if not task:
                    return _reject()
                (data/SLOT).unlink()
                return task
        initial = payload.get("initialNumSteps")
        if type(initial) is not int or initial < 1:
            return None
        # Queued sends can enter PreInvocation with the ORIGINAL input and
        # the SDK marker as the last step, before the control row is appended.
        # In this order the normal hook already has the right user input.
        slot = _read(data/SLOT)
        if (_fresh(slot) and slot.get("cid") == cid and slot.get("phase") == "dispatch"
                and slot.get("queued") and user_rows and user_rows[-1][0] == slot["step"]
                and slot["digest"] == _digest(text)):
            with file_lock(data/LOCK):
                if _read(data/SLOT) == slot:
                    rows = _records(slot)
                    if rows and rows[-1]["step_index"] == initial - 1 and _verified(slot, rows) == text:
                        (data/SLOT).unlink()
                        return None if model == slot["model"] else _reject()
        step = initial - 1
        if (previous.get("lastUserInputStep") == step
                or not (level := target_level(text, model, step))):
            return None
        ready = _read(data/READY)
        if time.time() - (data/READY).stat().st_mtime > 6 or not ready.get("instance"):
            return None
        stat = path.stat()
        tier = effective_account_tier(config)
        job = dict(instance=ready["instance"], cid=cid, step=step, dev=stat.st_dev, ino=stat.st_ino,
                   size=stat.st_size, digest=_digest(text), token=secrets.token_hex(8), level=level,
                   tier=tier, model=_target_model(text, model, step, level, account_tier=tier),
                   phase="preparing", at=time.time())
        for attempt in range(4):
            rows = _records(job)
            if any(r.get("type") != "SYSTEM_MESSAGE" for r in rows if r["step_index"] > step):
                return None
            if any(r["step_index"] == step and _text(r) == text for r in rows):
                break
            time.sleep(.08)
        else:
            return None
        # Cache evidence may select a model family, never veto an upgrade.
        default_xhigh_model = MODEL_IDS[desktop_models_for_tier(tier)["xhigh"][0]] + "-xhigh"
        if (level == "xhigh" and job["model"] != default_xhigh_model
                and not _reuse_for_brief_answer(job, model, text, rows, account_tier=tier)):
            job["model"] = default_xhigh_model
        try:
            queued = _queue_original(data, ready, job, text, model)
        except TRANSIENT:
            queued = False
        if not queued:
            # 升档超时不允许原请求静默降档。明确要降档时保留原来的高档仍可作答。
            if level not in ("high", "xhigh") or dr.EFFORTS.index(level) <= dr.EFFORTS.index(model.rpartition("-")[2]):
                return None
            if job.get("bound"):
                return _reject()
            pid = _desktop_pid()
            if not pid:
                return None
            # Only an unattempted, desktop-owned turn may wait for its original
            # conversation. A different chat remains free to use the queue.
            if job.get("outcome") != "invisible" or not dr.enabled(data):
                return _reject()
            parked = data/(".defer-" + cid)
            with file_lock(data/LOCK):
                if _read(data/READY) != ready or _fresh(_read(parked)):
                    return _reject()
                atomic_write_json(parked, dict(job, phase="held", desktop=pid))
        marker = _marker(job)
        return {"terminationBehavior": "terminate", "injectSteps": [
            {"systemMessage": {"systemMessage": marker, "metadata": {"user_markdown": marker}}}]}
    except TRANSIENT:
        return _reject() if control else None


def _queue_original(data, ready, job, text, model):
    """Only retire the locked request after the desktop confirms an enqueued follow-up."""
    started = time.monotonic()
    outcome = "invisible"
    timing = {}
    bound = False
    try:
        target = dr.window(None)
        frame = []
        if not target or not dr.is_desktop(target["pid"]):
            return False
        model_name, _, level = model.rpartition("-")
        family, effort = _job_selection(job)
        original = MODELS[model_name] + " " + EFFORT_LABELS[level]
        job.update(target=target)
        with file_lock(data/LOCK):
            if (_fresh(_read(data/SLOT)) or _read(data/READY) != ready or not dr.enabled(data)
                    or not load_config(data_dir=data)["desktopSubmitRouting"]):
                return False
            atomic_write_json(data/SLOT, job)
        # The native path binds to the actual WebArea URL, rather than
        # depending on provisional sidebar titles during a new chat.
        native = False
        def authorized():
            return (dr.enabled(data) and _read(data/SLOT) == job and _read(data/READY) == ready
                    and load_config(data_dir=data)["desktopSubmitRouting"])

        handoff = (_command(job), authorized, timing, started)
        if sys.platform == "darwin" and job.get("ino") and time.time() - job["at"] < 3:
            def claim_menu(url):
                return authorized() and dr.take_menu(data, target, url, text, original, new_chat=job["step"] == 0)
            status = dr.desktop_ax.select(target["pid"], job["cid"], text, original, family, effort,
                                          handoff=handoff, claim_menu=claim_menu)
            # 菜单重绘可能使旧控件失效。只允许重新核对目标，不允许再点一次菜单。
            if (status == "selection" and time.monotonic() - started < 3.5
                    and authorized() and dr.is_desktop(target["pid"])):
                rebound = dr.desktop_ax.select(target["pid"], job["cid"], text, original, family, effort,
                                               handoff=handoff, confirm_only=True)
                if rebound in ("queued", "input", "receipt", "selected", "matched"):
                    status = rebound
                timing["rechecked"] = True
            bound = status not in ("fallback", "untrusted")
            if status == "queued":
                with file_lock(data/LOCK):
                    if not authorized():
                        return False
                    atomic_write_json(data/SLOT, dict(job, phase="dispatch", queued=True))
                outcome = "queued"
                return True
            native = status in ("selected", "matched")
            timing["path"] = "driver-after-ax" if native else ("ax-queue" if bound else "driver-" + status)
            if bound and not native:
                # No second menu operation after a possibly delivered action.
                outcome = status
                return False
        if not native and not _visible_request(target, job["cid"], text, frame=frame):
            return False
        bound = True
        verified_at = time.monotonic()
        if not dr.enabled(data) or _read(data/SLOT) != job or _read(data/READY) != ready:
            return False
        budget = int((7.4 - (time.time() - job["at"])) * 1000)
        if budget < 2550:
            outcome = "deadline"
            return False
        # Reuse only the element handle from this call, never its text or screenshot.
        params = dict(target=target, cid=job["cid"], family=family, effort=effort,
                      original=original, selected=native,
                      command=_command(job), budget=budget, query=dr.HELD_MENU["query"]
                      + "|加入队列|排队|发送|自动选档" + ("|AXStaticText" if not job["step"] else ""))
        if not native:
            # Draft selection may finish after the sender snapshots the model.
            # Never toggle that menu again. The queue script still rechecks
            # the chat, model and empty editor before touching the composer.
            if _opening_token(frame, family + " " + effort):
                params["selected"] = True
                timing["path"] = "driver-preselected"
            else:
                token = _opening_token(frame, original)
                if token and time.monotonic() - verified_at < .15:
                    params["openingToken"] = token
        script = "const job=" + json.dumps(params) + ";\n" + _QUEUE_SCRIPT
        outcome = "driver"
        setup = round((time.monotonic()-started)*1000)
        try:
            result = dr.driver("run_script", script=script, timeout_ms=budget+250, timeout=budget/1000+.65)
            outcome = result.get("value") if result.get("ok") else "driver"
        finally:
            if (outcome in ("driver", "input", "receipt", "changed") and sys.platform == "darwin"
                    and job.get("ino") and authorized() and dr.is_desktop(target["pid"])):
                dr.desktop_ax.select(target["pid"], job["cid"], text, original, family, effort,
                                     handoff=handoff, cleanup=True)
        if (isinstance(outcome, list) and len(outcome) == 2 and outcome[0] == "queued"
                and type(outcome[1]) is int and 0 <= outcome[1] <= budget):
            if not params["selected"]:
                timing["selectedMs"] = setup + outcome[1]
            outcome = "queued"
        if outcome != "queued":
            return False
        with file_lock(data/LOCK):
            if _read(data/SLOT) != job:
                return False
            atomic_write_json(data/SLOT, dict(job, phase="dispatch", queued=True))
        return True
    finally:
        try:
            if outcome != "queued":
                with file_lock(data/LOCK):
                    if _read(data/SLOT) == job:
                        (data/SLOT).unlink(missing_ok=True)
            if outcome in ("queued", "driver", "invisible", "changed", "menu", "family", "context", "busy", "model",
                           "effort", "selection", "frame", "bounds", "deadline", "input", "receipt"):
                atomic_write_json(data/".submit-last", {"status": outcome, **timing,
                                  "elapsedMs": round((time.monotonic()-started)*1000)})
            dr.driver("end_session", timeout=.5)
        except TRANSIENT:
            pass
        if outcome != "queued":
            job.update(bound=bound, outcome=outcome)


_QUEUE_SCRIPT = r"""
// One Cua Driver session. Each action is scoped to the same window and
// a fresh element. No navigation or fallback to a frontmost window.
const {target, cid, family, effort, original, command, query, budget}=job;
const started=Date.now(), desired=family+' '+effort;
const options={...target,tree_format:'elements',query,include_screenshot:false,
               timeout_ms:2100,max_elements:4000};
let state, items, project, model, box, repaint;
const one=(role,match)=>{
  const hits=items.filter(e=>e.role===role && match(e.label||'',e));
  return hits.length===1 && hits[0].enabled!==false ? hits[0] : null;
};
const exact=(role,label)=>one(role,l=>l===label);
const group=()=>one('AXGroup',l=>l.startsWith('选择模型，当前：'));
const picker=()=>one('AXPopUpButton',l=>l.startsWith('选择模型，当前：'));
function active() {
  const header=one('AXButton',l=>l.startsWith('对话：'));
  const link=one('AXLink',(l,e)=>(e.url||'').endsWith('/c/'+cid));
  const root=one('AXLink',l=>l.startsWith('项目：'));
  if(!header || !link || !root || !root.url || (project && root.url!==project)) return false;
  const title=header.label.slice(3);
  if(title!==link.label && !items.some(e=>e.role==='AXStaticText' && [title,link.label].every(
      l=>l && l.length>=43 && l.endsWith('...') && (e.value||'').startsWith(l.slice(0,-3))))) return false;
  project=root.url;
  return true;
}
async function read(capture=false) {
  repaint=false;
  if(Date.now()-started>=budget)return false;
  state=await cua.call('get_window_state',{...options,include_screenshot:capture,max_dimension:640});
  if(state.pid!==target.pid || state.window_id!==target.window_id || state.truncated ||
     state.app_name!=='Antigravity')return false;
  items=state.elements.filter(e=>e.in_web_content&&!e.is_password);
  const p=picker();
  box=exact('AXTextArea','消息输入框');
  if(!box || !active())return false;
  if(!p){
    // Electron can publish the open group one frame before its button.
    // Wait only on the original, empty, bound composer. Never repeat a key.
    const g=group();
    repaint=!!g && empty() && g.label.split(/[.。] ?适用于 \/btw /)[0]==='选择模型，当前：'+original &&
            !items.some(e=>e.role==='AXPopUpButton'&&(e.label||'').startsWith('选择模型，当前：'));
    return false;
  }
  model=p.label.slice('选择模型，当前：'.length).split(/[.。] ?适用于 \/btw /)[0];
  return Date.now()-started<budget;
}
const empty=()=>!box.value && !exact('AXButton','发送消息');
async function press(e,key) {
  if(!e||!e.element_token||!empty()||Date.now()-started>=budget)throw Error('not ready');
  await cua.call('press_key',{...target,element_token:e.element_token,key,
                 post_action_wait:'none',delivery_mode:'background'});
}
async function waitFor(test,capture=false) {
  for(let i=0;i<3;++i) {
    if(!await read(capture)){
      if(repaint)continue;
      return false;
    }
    if(!empty()||![original,desired].includes(model))return false;
    if(test())return true;
  }
  return false;
}
// During a rapid submit the first accessibility snapshot may still be
// publishing the input controls. Never press through an ambiguous state.
const option=()=>one('AXMenuItem',l=>l.startsWith(family+' '));
const menu=()=>one('AXMenu',l=>l.startsWith(family+' '));
if(!job.selected) {
if(job.openingToken) {
  // The host just checked window, project, chat, full task, model and empty composer.
  // Recheck the live chat before selecting any family or effort.
  await cua.call('press_key',{...target,element_token:job.openingToken,key:'space',
                  post_action_wait:'none',delivery_mode:'background'});
} else {
  if(!await read() && !await read())return 'context';
  if(model!==original)return 'model';
  if(!empty()||group())return 'busy';
  await press(picker(),'space');
}
if(!await waitFor(option)||model!==original)return 'menu';
if(!menu()){
  await press(option(),'right');
  if(!await waitFor(menu)||model!==original)return 'family';
}
const choice=exact('AXMenuItem',effort);
if(!choice || !menu() || menu().element_index==null || choice.parent_index!==menu().element_index ||
   !exact('AXStaticText','思考力度'))return 'effort';
await press(choice,'space');
}
if(!await waitFor(()=>model===desired&&!group(),true))return 'selection';
const selected=Date.now()-started;
const bounds=state.window_bounds,f=box.frame,w=state.screenshot_width,h=state.screenshot_height;
if(!state.screenshot_frame_valid||!bounds||!f||!(f.w>0&&f.h>0&&w>0&&h>0))return 'frame';
const left=f.x-bounds.x,top=f.y-bounds.y;
if(!(left>=0 && top>=0 && left+f.w<=bounds.width && top+f.h<=bounds.height))return 'bounds';
const x=(left+f.w/2)*w/bounds.width,y=(top+f.h/2)*h/bounds.height;
// Leave time for writing, checking the editor and verifying the receipt.
if(Date.now()-started>budget-2400)return 'deadline';
await cua.call('type_text',{...target,x,y,text:command,delivery_mode:'background',post_action_wait:'none'});
for(let i=0;i<3;++i){
  if(!await read() || model!==desired || group() || (box.value && box.value!==command))return 'changed';
  const button=one('AXButton',l=>['发送消息','加入队列','将消息加入队列','排队发送消息','消息排队','排队发送','消息加入队列'].includes(l));
  if(box.value!==command || !button || !button.element_token)continue;
  await cua.call('click',{...target,element_token:button.element_token,delivery_mode:'background',post_action_wait:'none'});
  for(let j=0;j<3;++j) {
    if(!await read())return 'receipt';
    if(!box.value && items.some(e=>e.role==='AXStaticText' && e.value===command))return ['queued',selected];
  }
  return 'receipt';
}
return 'input';
"""


class Listener:
    """One active, short-lived hold. A restart never takes over an old send."""
    def __init__(self, data):
        self.data = data
        self.instance = secrets.token_hex(12)
        self.heartbeat = self.deferred_at = 0
        self.menu = None
        self.attempts = 0

    def _live(self, job):
        return (_fresh(job) and dr.enabled(self.data) and load_config(data_dir=self.data)["desktopSubmitRouting"]
                and _read(self.data/SLOT) == job and dr.is_desktop(job["target"]["pid"])
                and bool(_verified(job, _records(job))))

    def _resume_visible(self):
        if time.monotonic() < self.deferred_at or not dr.enabled(self.data):
            return
        self.deferred_at = time.monotonic() + .65
        for path in self.data.glob(".defer-*"):
            if not re.fullmatch(r"\.defer-[a-f0-9-]{36}", path.name):
                continue
            job = _read(path)
            if not _fresh(job) or job.get("instance") != self.instance:
                with file_lock(self.data/LOCK):
                    if _read(path) == job:
                        path.unlink(missing_ok=True)
                continue
            if (path.name != ".defer-" + job.get("cid", "") or job.get("phase") != "held"
                    or not _verified(job, _records(job))):
                continue
            target = dr.window(None)
            if not target or target["pid"] != job.get("desktop") or not dr.is_desktop(target["pid"]):
                continue
            marker = _marker(job)
            frame = _screen(target, marker, timeout=2)
            if not _bound(frame, job["cid"], marker) or not dr.composer(frame, empty=True):
                continue
            with file_lock(self.data/LOCK):
                if (_read(path) == job and not (self.data/SLOT).exists()
                        and _fresh(job) and _verified(job, _records(job))):
                    path.unlink()
                    atomic_write_json(self.data/SLOT, dict(job, target=target))
            return

    def poll(self):
        if not load_config(data_dir=self.data)["desktopSubmitRouting"]:
            return False
        if time.monotonic() >= self.heartbeat:
            atomic_write_json(self.data/READY, {"instance": self.instance})
            self.heartbeat = time.monotonic() + 2
        job = _read(self.data/SLOT)
        if not job:
            self._resume_visible()
            return True
        if not _fresh(job) or job.get("instance") != self.instance:
            with file_lock(self.data/LOCK):
                if _read(self.data/SLOT) == job:
                    (self.data/SLOT).unlink(missing_ok=True)
            return True
        if job.get("phase") != "held" or not self._live(job):
            return True
        target, marker = job["target"], _marker(job)
        if dr.window(None) != target:
            return True
        items = _screen(target, marker, capture=self.menu == job["token"])
        form = dr.composer(items, empty=True)
        if not form or not _bound(items, job["cid"], marker):
            return True
        wanted = " ".join(_job_selection(job))
        opened = dr.unique(items, "AXGroup", dr.PICKER, prefix=True)
        if opened and self.menu != job["token"]:
            return True
        if form[1] != wanted:
            if self.menu != job["token"]:
                self.attempts = 0
            if self.attempts >= 3:
                return True
            self.menu = job["token"]
            self.attempts += 1
            dr.switch(target, items, job["level"], lambda: self._live(job),
                      resume=bool(opened), held_model=_job_selection(job),
                      held=lambda rows: _bound(rows, job["cid"], marker),
                      selected=lambda rows: self._continue(job, rows),
                      account_tier=job.get("tier", "free"))
            return True
        if not opened:
            if self.menu != job["token"]:
                items = _screen(target, marker, capture=True)
                form = dr.composer(items, empty=True)
                if (not form or form[1] != wanted or not _bound(items, job["cid"], marker)
                        or dr.unique(items, "AXGroup", dr.PICKER, prefix=True)):
                    return True
            self._continue(job, items)
        return True

    def _continue(self, job, items):
        target, marker = job["target"], _marker(job)
        box = dr.unique(items, "AXTextArea", "消息输入框")
        if (not box or not box.get("element_token") or not box.get("_point")
                or box.get("value") or not self._live(job)):
            return
        # Commit to a single attempt before any composer write, even on timeout.
        with file_lock(self.data/LOCK):
            if _read(self.data/SLOT) != job:
                return
            job = dict(job, phase="dispatch")
            atomic_write_json(self.data/SLOT, job)
        if not self._live(job):
            return
        view = dict(dr.VIEW, query=dr.QUERY + "|AXLink|" + marker, since=None)
        x, y = box["_point"]
        args = dict(x=x, y=y, text=_command(job), delivery_mode="background", post_action_wait="none")
        try:
            result = dr.driver("run_steps", **target, steps=[dict(tool="type_text", args=args)],
                               delay_ms=0, observe=view)
            rows = dr.controls(result.get("observation", {}).get("state", {}), target)
            if not self._confirm(job, rows):
                rows = _screen(target, marker)
            if not self._confirm(job, rows) or not self._live(job):
                return
            send = dr.unique(rows, "AXButton", "发送消息")
            if send and send.get("element_token"):
                dr.driver("run_steps", **target, steps=[dict(tool="click", args={
                    "element_token": send["element_token"], "post_action_wait": "none",
                    "delivery_mode": "background"})], delay_ms=0, observe=view)
        finally:
            # 即使驱动超时也只检查这一条指令。成功入队或用户已编辑时不会清除。
            if sys.platform == "darwin" and job.get("desktop") == target["pid"] and self._live(job):
                family, effort = _job_selection(job)
                dr.desktop_ax.select(target["pid"], job["cid"], marker, family + " " + effort, family, effort,
                                     handoff=(_command(job), lambda: self._live(job), {}, time.monotonic()),
                                     cleanup=True)

    @staticmethod
    def _confirm(job, rows):
        form = dr.composer(rows)
        return bool(form and form[:2] == (_command(job), " ".join(_job_selection(job)))
                    and not dr.unique(rows, "AXGroup", dr.PICKER, prefix=True)
                    and _bound(rows, job["cid"], _marker(job)))
