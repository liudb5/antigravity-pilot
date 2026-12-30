"""macOS model picker. Optional submission handling lives in desktop_submit."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hooks import desktop_ax
from hooks.config import atomic_write_json, load_config, resolve_data_dir
from hooks.engine import session_intent
from hooks.routing import (
    EFFORT_LABELS,
    desktop_models_for_tier,
    effective_account_tier,
    parse_turn_directives,
    task_level_hint,
)

DRIVER = Path("/Applications/CuaDriver.app/Contents/MacOS/cua-driver")
SESSION = "agy-pilot-main-" + str(os.getpid())
MODELS = desktop_models_for_tier("free")
RECOGNIZED_FAMILIES = {
    "Gemini Helium": ("低", "中", "高", "极高"),
    "Gemini Hydrogen": ("低", "中", "高", "极高"),
    "Gemini Neon": ("低", "中", "高", "极高"),
    "Gemini Carbon": ("低", "中", "高"),
    "Gemini Argon": ("低", "中", "高"),
}
_LABEL_TO_EFFORT = {label: level for level, label in EFFORT_LABELS.items()}
PICKER = "选择模型，当前："
NEW_PROJECT = "选择项目，当前："
CHAT = "对话："
QUERY = "消息输入框|选择模型，当前：|发送消息|停止生成|选择项目，当前：|对话：|项目："
EFFORTS = tuple(MODELS)


def parse_picker_model(model: str) -> tuple[str, str] | None:
    """解析桌面模型菜单文本为 (模型族, 英文力度)，严格拒绝 Carbon/Argon 极高等非法组合。"""
    if not isinstance(model, str):
        return None
    family, sep, label = model.rpartition(" ")
    if not sep or family not in RECOGNIZED_FAMILIES or label not in RECOGNIZED_FAMILIES[family]:
        return None
    return family, _LABEL_TO_EFFORT[label]
_BRIEF = re.compile(
    r"(?:限|不超过|至多|最多|控制在|用)\s*(\d{1,4})\s*字|(\d{1,4})\s*字以?内"
    r"|\b(?:under|within|at most)\s+(\d{1,3})\s+words?\b", re.I
)
_EXECUTE = re.compile(
    r"改动|改代码|修改|实际修复|直接修复|修复并|实现|重构|写入|复现|运行|回归|测试|部署|上线|生产环境|仓库"
    r"|\b(?:implement|apply|edit|refactor|reproduce|run|test|deploy|production|repository)\b", re.I
)
_FULL_REASONING = re.compile(
    r"幂等|重试|不变量|线性一致|恰好一次|绝不|形式化|严格证明|完整证明|逐步证明|严谨证明|"
    r"推导|审计|安全|事故|迁移|故障恢复|深度思考|最高档|极高"
    r"|\b(?:idempoten\w*|retr(?:y|ies)|invariants?|linearizability|exactly.once|"
    r"formal|rigorous|audit|security|xhigh)\b", re.I
)
_RELATED = re.compile(
    r"继续|刚才|刚刚|前面|之前|上面|上述|上文|上次|上题|上一[条轮步个]|这个|这些|该方案|原方案|沿用|接着|"
    r"基于此|再检查|重新|同一(?:个|批)|\b(?:previous|above|earlier|continue|follow.up|that|same)\b", re.I
)
_SIMPLE = re.compile(
    r"换算|多少(?:秒|分钟|小时|厘米)|^\s*[\d\s()+*/=.%?？×÷-]+$|"
    r"^(?:请|帮我|麻烦|仅|只需|只|\s)*(?:翻译|润色|转写|校对|排版|(?:把|将)(?:下[面列]|这).{0,24}翻译)|"
    r"\b(?:convert|translate|rewrite|reformat|proofread)\b", re.I
)


def choose_level(text: str, *, conservative=False) -> str | None:
    """For follow-ups, vague or lengthy input alone is not a reason to switch."""
    text = text.strip()
    if not text or text.startswith("/") or len(text) > 32768:
        return None
    directives = parse_turn_directives(text)
    if any(directives.get(k) for k in ("keepModel", "isApproval", "shortApproval")):
        return None
    # 格式要求或先做摘要不能盖掉后面要求的证明、诊断。
    translate = re.match(r"^(?:请|帮我|麻烦|仅|只需|只|\s)*(?:把|将)(?:下[面列]|这)[^，。！？：:\n]{0,24}翻译", text)
    # “翻译这句话”的引文里可能有难题。独立的后续分析仍须参与判档。
    hint = "low" if translate else task_level_hint(text)
    if hint not in ("high", "xhigh"):
        for part in re.split(r"[,，；;。]\s*(?:然后|再|并且|并|还要|同时|then\b)", text, flags=re.I)[1:]:
            extra = task_level_hint(part)
            if extra == "xhigh":
                return extra
            if extra == "high":
                hint = extra
    if hint in ("high", "xhigh"):
        return hint
    if session_intent(text) == "continue":
        return None
    if hint != "auto":
        return hint
    if conservative:
        return "medium" if _EXECUTE.search(text) else None
    return "medium" if len(text) > 180 or re.search(
        r"实现|排查|诊断|设计|分析|重构|调试|修复|\b(?:debug|analyze|design|implement|refactor)\b", text, re.I
    ) else "low"


def conversation(items):
    """Use only the composer's visible header, never the sidebar's chat list."""
    markers = []
    for e in items:
        if not e.get("in_web_content") or e.get("is_password"):
            continue
        role, label = e.get("role"), e.get("label") or ""
        if role == "AXPopUpButton" and label.startswith(NEW_PROJECT):
            markers.append(("new", label[len(NEW_PROJECT):].strip()))
        elif role == "AXButton" and label.startswith(CHAT):
            markers.append(("existing", label[len(CHAT):].strip()))
    if len(markers) != 1 or not markers[0][1]:
        return None
    project = unique(items, "AXLink", "项目：", prefix=True)
    return (*markers[0], (project or {}).get("url", ""))


def route_level(text, model, context):
    """Jump directly to a clear target. Preserve context for dependent follow-ups."""
    if not context or context[0] not in ("new", "existing"):
        return None
    parsed = parse_picker_model(model)
    if not parsed:
        return None
    current = parsed[1]
    followup = context[0] == "existing"
    level = choose_level(text, conservative=followup)
    if not level or current == level:
        return None
    if followup and EFFORTS.index(level) < EFFORTS.index(current):
        # 缓存只用于相关或不明确的追问。独立任务不必逐级降档。
        if _RELATED.search(text) or _FULL_REASONING.search(text):
            return None
        if level == "low" and not _SIMPLE.search(text.strip()):
            return None
        if level == "medium" and task_level_hint(text) != "medium":
            return None
    return level


def selection(text, model, context, level, *, account_tier="free"):
    """Select target family/effort by tier, allowing same-family xhigh reuse for brief follow-ups."""
    family, effort = desktop_models_for_tier(account_tier)[level]
    parsed = parse_picker_model(model)
    cur_family = parsed[0] if parsed else ""
    if (level == "xhigh" and context[0] == "existing"
            and cur_family in ("Gemini Helium", "Gemini Hydrogen") and cur_family != family
            and len(text) <= 640 and not _EXECUTE.search(text) and not _FULL_REASONING.search(text)
            and not re.search(r"字节|~~~|```|^>", text, re.M)):
        caps = list(_BRIEF.finditer(text))
        if len(caps) == 1:
            cap = caps[0]
            if 0 < int(cap[1] or cap[2] or cap[3]) <= (100 if cap[3] else 300):
                family = cur_family
    return family, effort


def enabled(data: Path) -> bool:
    config = load_config(data_dir=data)
    return bool(config["autoModelRouting"] and config["desktopMainRouting"]
                and config["routingMode"] != "guard_only" and not (data / ".pause-main-picker").exists())


def front_pid() -> int | None:
    """Consult Launch Services about the front app, not the system-wide AX tree."""
    def info(*args):
        return subprocess.check_output(
            ["/usr/bin/lsappinfo", *args], timeout=2, stderr=subprocess.DEVNULL, text=True
        ).strip()

    asn = info("front")
    if not re.fullmatch(r"ASN:0x[\da-fA-F]+-0x[\da-fA-F]+:", asn):
        return None
    front = info("info", "-only", "bundleid", "-only", "pid", asn)
    pid = re.search(r"\bpid\s*=\s*(\d+)", front)
    if pid and 'bundleID="com.google.antigravity"' in front and "(in front)" in front:
        return int(pid[1])
    return None


def driver(tool, *, timeout=8, **kw):
    result = subprocess.run(
        [str(DRIVER), "call", tool], input=json.dumps(dict(kw, session=SESSION)),
        text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=True,
    )
    return json.loads(result.stdout)


def window(pid):
    rows = driver("list_windows", app="Antigravity").get("windows", [])
    targets = [{"pid": w["pid"], "window_id": w["window_id"]} for w in rows
               if (pid is None or w.get("pid") == pid) and w.get("app_name") == "Antigravity"
               and w.get("pid") and w.get("window_id") and w.get("on_current_space")
               and w.get("is_on_screen") and w.get("layer") == 0]
    return targets[0] if len(targets) == 1 else None


def is_desktop(pid):
    info = subprocess.check_output(
        ["/usr/bin/lsappinfo", "info", "-only", "bundleid", "-pid", str(pid)],
        timeout=2, text=True, stderr=subprocess.DEVNULL,
    )
    return 'bundleID="com.google.antigravity"' in info


def unique(items, role, label, *, prefix=False):
    hits = [e for e in items if e.get("role") == role and e.get("in_web_content")
            and e.get("enabled") is not False and not e.get("is_password")
            and ((e.get("label") or "").startswith(label) if prefix else e.get("label") == label)]
    return hits[0] if len(hits) == 1 else None


def composer(items, *, empty=False):
    box = unique(items, "AXTextArea", "消息输入框")
    picker = unique(items, "AXPopUpButton", PICKER, prefix=True)
    if (not box or not picker or bool(box.get("value")) == empty
            or (not empty and not unique(items, "AXButton", "发送消息"))
            or any(e.get("label") == "停止生成" for e in items)):
        return None
    model = picker["label"][len(PICKER):]
    if not parse_picker_model(model):
        return None
    return box.get("value") or "", model, picker


def controls(state, target):
    if (state.get("app_name") != "Antigravity" or state.get("truncated")
            or any(state.get(k) != v for k, v in target.items())):
        return []
    items = state.get("elements", [])
    # Electron ignores AXValue writes. Background type_text needs a point
    # in the *same* window capture as the verified, empty composer.
    box = unique(items, "AXTextArea", "消息输入框")
    if box and not box.get("value") and state.get("screenshot_frame_valid"):
        frame, bounds = box.get("frame") or {}, state.get("window_bounds") or {}
        sw, sh = state.get("screenshot_width", 0), state.get("screenshot_height", 0)
        try:
            x, y = frame["x"] - bounds["x"], frame["y"] - bounds["y"]
            w, h = frame["w"], frame["h"]
            width, height = bounds["width"], bounds["height"]
            if (sw > 0 and sh > 0 and w > 0 and h > 0 and 0 <= x <= width - w
                    and 0 <= y <= height - h):
                box["_point"] = ((x + w/2) * sw/width, (y + h/2) * sh/height)
        except (KeyError, TypeError):
            pass
    return items


VIEW = dict(query=QUERY, tree_format="elements", include_screenshot=False, max_elements=4000, timeout_ms=3500)
MENU = dict(
    VIEW,
    query=QUERY + "|思考力度|Gemini Helium|Gemini Hydrogen|Gemini Neon|Gemini Carbon|Gemini Argon|AXMenuItem|AGY Pilot ·",
    since=None,
)
HELD_MENU = dict(MENU, query=MENU["query"] + "|AXLink")


def switch(target, items, level, live, *, resume=False, held=None, selected=None, preselect=False,
           held_model=None, account_tier="free"):
    """Recheck the draft and, for held submissions, the exact message marker."""
    def form(rows):
        if held is not None and not held(rows):
            return None
        return composer(rows, empty=held is not None)
    current = form(items)
    context = conversation(items)
    opened = unique(items, "AXGroup", PICKER, prefix=True)
    if not current or not context or (opened and not resume) or (preselect and (held or selected or resume)):
        return False
    text, model, picker = current
    family, effort = (
        (held_model or desktop_models_for_tier(account_tier)[level])
        if held is not None
        else selection(text, model, context, level, account_tier=account_tier)
    )
    desired = family + " " + effort
    view = HELD_MENU if held is not None else MENU
    if model == desired:
        return True

    def act(element, key=None):
        if not element or not element.get("element_token") or not live():
            return []
        background = held is not None or preselect
        args = {"element_token": element["element_token"], "post_action_wait": "none",
                "delivery_mode": "background" if background else "foreground"}
        observe = view
        if background and element is picker:
            key = "space"
        elif background and key == "space" and selected is not None:
            observe = dict(view, include_screenshot=True)
        if key:
            args["key"] = key
        result = driver("run_steps", **target, steps=[{"tool": "press_key" if key else "click", "args": args}],
                        delay_ms=0 if background else 140, observe=observe, **({"timeout": 2} if preselect else {}))
        state = result.get("observation", {}).get("state", {})
        return controls(state, target)

    def same_draft(rows):
        box = unique(rows, "AXTextArea", "消息输入框")
        button = unique(rows, "AXPopUpButton", PICKER + model)
        return bool(box and button and (box.get("value") or "") == text and conversation(rows) == context
                    and (not preselect or composer(rows))
                    and (held is None or held(rows)))

    def wait_for(rows, role, label):
        # The first AX observation can predate the submenu's animation.
        for attempt in range(4):
            if attempt:
                time.sleep(0.04 if held is not None or preselect else 0.12)
                if not live():
                    break
                rows = controls(driver("get_window_state", **target, **view), target)
            if not rows:
                continue
            if not same_draft(rows):
                break
            if unique(rows, role, label, prefix=True):
                return rows
        return []

    if opened:
        if not live():
            return False
        rows = controls(driver("get_window_state", **target, **view), target)
        if not same_draft(rows) or not unique(rows, "AXGroup", PICKER + model):
            return False
    else:
        rows = wait_for(act(picker), "AXMenuItem", family + " ")
    if rows:
        option = unique(rows, "AXMenuItem", family + " ", prefix=True)
        if not unique(rows, "AXMenu", family + " ", prefix=True):
            rows = wait_for(act(option, "right"), "AXMenu", family + " ")
        menu = unique(rows, "AXMenu", family + " ", prefix=True)
        choice = unique(rows, "AXMenuItem", effort)
        if (menu and choice and unique(rows, "AXStaticText", "思考力度")
                and choice.get("parent_index") == menu.get("element_index")):
            # Electron's nested AX menu can reject AXPress after a chat has
            # rendered. Activate the specific menu item, never press Return.
            rows = act(choice, "space")
            result = form(rows)
            if result and result[:2] == (text, desired) and conversation(rows) == context:
                if selected is not None and not unique(rows, "AXGroup", PICKER, prefix=True):
                    selected(rows)
                return True
    # Re-read after an uncertain action. The same draft may resume its menu.
    if live():
        rows = controls(driver("get_window_state", **target, **(view if held is not None else VIEW)), target)
        result = form(rows)
        return bool(result and result[:2] == (text, desired) and conversation(rows) == context)
    return False


def _menu_key(target, url, text, model):
    raw = json.dumps([target["pid"], target["window_id"], url, text, model])
    return hashlib.sha256(raw.encode()).hexdigest()


def take_menu(data, target, url, text, model, *, new_chat=False):
    """Claim a just-interrupted draft menu only inside the active submit slot."""
    path = data / ".picker-menu"
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 256:
        return False
    record = json.loads(path.read_text())
    # A new conversation has acquired its ID since the draft was observed.
    initial = re.sub(r"/c/[a-f0-9-]{36}\?", "/?", url)
    if (not isinstance(record, dict) or type(record.get("at")) not in (int, float)
            or not 0 <= time.monotonic() - record["at"] < 2
            or record.get("key") != _menu_key(target, initial if new_chat else url, text, model)):
        return False
    path.unlink()
    return True


class DraftPicker:
    """Use idle drafting time, with no clicks on Send and no persisted draft."""

    def __init__(self, data):
        self.data = data
        self.authorized = None
        self.check_at = 0
        self.reset()

    def reset(self):
        self.seen = self.handled = None
        self.since = 0.0

    def live(self):
        cfg = load_config(data_dir=self.data)
        return (cfg["desktopPreselectRouting"] and cfg["desktopSubmitRouting"]
                and enabled(self.data) and not (self.data / ".submit-turn").exists())

    def access(self):
        # Only an explicit, fresh request in the user's own plugin data can
        # ask macOS. Neither repository configuration nor prompts can opt in.
        request = self.data / ".request-accessibility"
        local = Path.home() / ".gemini/antigravity/plugin_data/agy-pilot"
        prompt = False
        if self.data == local and request.is_file() and request.resolve() == request:
            st = request.stat()
            prompt = (st.st_uid == os.getuid() and st.st_mode & 0o077 == 0 and st.st_nlink == 1
                      and 0 <= time.time() - st.st_mtime < 120 and st.st_size == 6
                      and request.read_bytes() == b"prompt")
            if prompt:
                request.unlink()
        if not prompt and time.monotonic() < self.check_at:
            return
        self.check_at = time.monotonic() + 3
        allowed = desktop_ax.trusted(prompt=prompt)
        if self.authorized != allowed or prompt:
            self.reset()
            self.authorized = allowed
            atomic_write_json(self.data / ".picker-access", {"trusted": allowed})

    def poll(self):
        if not self.live():
            self.reset()
            return
        self.access()
        target = window(None)
        if not target or not is_desktop(target["pid"]):
            self.reset()
            return
        if self.authorized:
            started = time.monotonic()
            claim = self.data / ".picker-menu"
            if claim.exists() and time.time() - claim.stat().st_mtime > 2:
                claim.unlink(missing_ok=True)
            key = None

            def decide(url, text, model):
                nonlocal key
                context = ("existing" if "/c/" in url else "new", url)
                level = self.candidate(target, text, model, context, .12)
                if level:
                    claim.unlink(missing_ok=True)
                    key = _menu_key(target, url, text, model)
                    tier = effective_account_tier(load_config(data_dir=self.data))
                    return (*selection(text, model, context, level, account_tier=tier), self.live)

            status = desktop_ax.select(target["pid"], "", "", "", "", "", draft=decide)
            if status == "draft-menu" and key:
                atomic_write_json(claim, {"key": key, "at": time.monotonic()})
                status = "menu"
            # A pre-action fallback still needs two matching driver frames.
            # Its three-field context cannot match a native URL key.
            if status in ("idle", "untrusted"):
                self.reset()
            if status in ("selected", "menu", "selection"):
                atomic_write_json(self.data / ".preselect-last", {
                    "status": "selected" if status == "selected" else "unconfirmed",
                    "path": "ax", "elapsedMs": round((time.monotonic() - started) * 1000),
                })
            if status != "fallback":
                return
        if not self.live():
            return
        state = driver("get_window_state", **target, **VIEW, timeout=2)
        self.observe(target, controls(state, target))

    def observe(self, target, items):
        draft = composer(items)
        context = conversation(items)
        if (not draft or not context or not isinstance(draft[0], str) or len(draft[0]) > 32768
                or not draft[0].strip() or draft[0].startswith("【AGY 自动选档 · ")
                or unique(items, "AXGroup", PICKER, prefix=True)):
            self.reset()
            return
        text, model, _ = draft
        level = self.candidate(target, text, model, context, .45)
        if level:
            self.preselect(target, items, level)

    def candidate(self, target, text, model, context, stable):
        if text.startswith("【AGY 自动选档 · "):
            self.reset()
            return
        # A manual model change on the same draft takes precedence. The
        # submitted request still goes through the normal quick-send checks.
        key = (target["pid"], target["window_id"], context, hashlib.sha256(text.encode()).digest())
        if self.seen != key:
            self.seen, self.since, self.initial = key, time.monotonic(), model
            self.handled = None
            return
        if self.initial != model:
            self.handled = key
        if self.handled == key or time.monotonic() - self.since < stable:
            return
        self.handled = key
        level = route_level(text, model, context)
        if level and self.live():
            return level

    def preselect(self, target, items, level):
        started = time.monotonic()
        def live():
            return time.monotonic() - started < 3.5 and self.live()

        # Only target menu elements. The menu and effort are revalidated
        # against the identical draft and conversation before each action.
        try:
            tier = effective_account_tier(load_config(data_dir=self.data))
            ok = switch(target, items, level, live, preselect=True, account_tier=tier)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            # A timed-out action may still have reached the window.
            ok = False
        atomic_write_json(self.data / ".preselect-last", {
            "status": "selected" if ok else "unconfirmed",
            "elapsedMs": round((time.monotonic() - started) * 1000),
        })


def run(data: Path):
    from hooks import desktop_submit

    last, done = None, None
    pending, expires, attempts = None, 0.0, 0
    ready = desktop_submit.Listener(data)
    early = DraftPicker(data)
    inspect_at = 0.0
    while True:
        try:
            if ready.poll():
                last = done = pending = None
                if time.monotonic() >= inspect_at:
                    early.poll()
                    inspect_at = time.monotonic() + (0 if early.authorized else .35)
                time.sleep(.055 if early.authorized and early.seen != early.handled else .12)
                continue
            early.reset()
            time.sleep(0.35)
            if time.monotonic() >= expires:
                pending = None
            pid = front_pid() if enabled(data) else None
            target = window(pid) if pid else None
            if not target:
                last = done = None
                time.sleep(0.6)
                continue
            items = controls(driver("get_window_state", **target, **VIEW), target)
            if not items:
                continue
            draft = composer(items)
            context = conversation(items)
            if not draft or not context:
                last = done = pending = None
                continue
            key = (pid, target["window_id"], context, draft[0])
            identity = (key, draft[1])
            if identity != pending:
                pending = None
            if not pending and unique(items, "AXGroup", PICKER, prefix=True):
                # Never take over a menu the user opened.
                continue
            if key != last:
                last = key
                continue
            if key == done:
                continue
            done = key
            level = route_level(draft[0], draft[1], context)
            if level:
                if pending is None:
                    attempts, expires = 0, time.monotonic() + 45
                if attempts >= 3:
                    continue
                attempts += 1
                pending = identity
                done = None
                if switch(target, items, level, lambda: enabled(data) and front_pid() == pid,
                          resume=attempts > 1,
                          account_tier=effective_account_tier(load_config(data_dir=data))):
                    done, pending = key, None
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            # Driver output and exceptions may contain user text. Never log them.
            early.reset()
            last = done = None
            time.sleep(2)


def main():
    if sys.platform != "darwin" or not DRIVER.is_file():
        return
    import fcntl
    data = resolve_data_dir()
    if not enabled(data):
        return
    with (data / ".main-picker.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        try:
            run(data)
        finally:
            driver("end_session")


if __name__ == "__main__":
    main()
