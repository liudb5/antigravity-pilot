"""Fast, permission-checked macOS model picker for one verified desktop turn.

The draft watcher never writes. Only an already submitted, verified original
can authorize a single scoped queue operation in the same window.
"""
from __future__ import annotations

import ctypes as ct
import re
import sys
import time


_CONTROL = "请按上一条任务的原始要求作答，严格遵守格式和篇幅，不加附言。"


class _Stop(Exception):
    pass


def _require(condition):
    if not condition:
        raise _Stop


def trusted(*, prompt=False):
    """Check this process. A user-initiated prompt is asynchronous on macOS."""
    if sys.platform != "darwin":
        return False
    try:
        ax = ct.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
        ax.AXIsProcessTrusted.restype = ct.c_bool
        if ax.AXIsProcessTrusted():
            return True
        if not prompt:
            return False
        ptr = ct.c_void_p
        key = ptr.in_dll(ax, "kAXTrustedCheckOptionPrompt")
        value = ptr.in_dll(ax, "kCFBooleanTrue")
        create = ax.CFDictionaryCreate
        create.argtypes = [ptr, ct.POINTER(ptr), ct.POINTER(ptr), ct.c_long, ptr, ptr]
        create.restype = ptr
        options = create(None, ct.byref(key), ct.byref(value), 1, None, None)
        if not options:
            return False
        try:
            check = ax.AXIsProcessTrustedWithOptions
            check.argtypes, check.restype = [ptr], ct.c_bool
            return check(options)
        finally:
            ax.CFRelease.argtypes, ax.CFRelease.restype = [ptr], None
            ax.CFRelease(options)
    except (AttributeError, OSError, ValueError, ct.ArgumentError):
        return False


def select(pid, cid, text, original, family, effort, *, draft=None, handoff=None, cleanup=False,
           confirm_only=False, claim_menu=None):
    """Return fallback only before the first action. Never replay an AX press."""
    if sys.platform != "darwin" or (draft is None and not re.fullmatch(r"[a-f0-9-]{36}", cid)):
        return "fallback"
    if ((cleanup or confirm_only) and not handoff) or (cleanup and confirm_only):
        return "invalid"
    if handoff and (draft or not re.fullmatch(r"【AGY 自动选档 · [0-9a-f]{16}】" + re.escape(_CONTROL), handoff[0])):
        return "invalid"
    owned = []
    outcome = "fallback"
    try:
        ax = ct.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
        ptr, integer, size, boolean = ct.c_void_p, ct.c_int, ct.c_long, ct.c_bool

        def api(symbol, result, *args):
            fn = getattr(ax, symbol)
            fn.restype, fn.argtypes = result, list(args)
            return fn

        if not api("AXIsProcessTrusted", boolean)():
            return "untrusted"
        release = api("CFRelease", None, ptr)
        create = api("CFStringCreateWithCString", ptr, ptr, ct.c_char_p, integer)
        copy = api("AXUIElementCopyAttributeValue", integer, ptr, ptr, ct.POINTER(ptr))
        kind = api("CFGetTypeID", size, ptr)
        string_type = api("CFStringGetTypeID", size)()
        boolean_type = api("CFBooleanGetTypeID", size)()
        array_type = api("CFArrayGetTypeID", size)()
        url_type = api("CFURLGetTypeID", size)()
        url_string = api("CFURLGetString", ptr, ptr)
        same = api("CFEqual", boolean, ptr, ptr)
        count = api("CFArrayGetCount", size, ptr)
        member = api("CFArrayGetValueAtIndex", ptr, ptr, size)
        read = api("CFStringGetCString", boolean, ptr, ptr, size, integer)
        truth = api("CFBooleanGetValue", boolean, ptr)
        press = api("AXUIElementPerformAction", integer, ptr, ptr)
        focus = api("AXUIElementSetAttributeValue", integer, ptr, ptr, ptr)
        key = api("CGEventCreateKeyboardEvent", ptr, ptr, ct.c_ushort, boolean)
        post = api("CGEventPostToPid", None, integer, ptr)
        flags = api("CGEventSetFlags", None, ptr, ct.c_ulonglong)
        symbols = {}
        deadline = time.monotonic() + (1.1 if handoff else .65)
        buf = ct.create_string_buffer(131073 if draft else max(4096, len(text.encode()) + 1))

        def own(value):
            _require(value)
            owned.append(value)
            return value

        def symbol(name):
            if name not in symbols:
                symbols[name] = own(create(None, name.encode(), 0x08000100))
            return symbols[name]

        def attr(node, name):
            _require(node and time.monotonic() < deadline)
            result = ptr()
            if copy(node, symbol(name), ct.byref(result)) == 0 and result.value:
                return own(result.value)
            return None

        def value(node, name="AXRole"):
            v = attr(node, name)
            if v and kind(v) == url_type:
                v = url_string(v)
            if v and kind(v) == string_type and read(v, buf, len(buf), 0x08000100):
                return buf.value.decode()
            return None

        def label(node):
            return value(node, "AXTitle") or value(node, "AXDescription") or ""

        def matches(node, name, expected):
            v = attr(node, name)
            return v and same(v, expected)

        def check_flag(node, name, expected):
            v = attr(node, name)
            return v and kind(v) == boolean_type and truth(v) == expected

        def children(node, name="AXChildren"):
            v = attr(node, name)
            if not v:
                return []
            _require(kind(v) == array_type and count(v) <= 512)
            return [member(v, i) for i in range(count(v))]

        def walk(node, depth):
            yield node
            if depth:
                for child in children(node):
                    yield from walk(child, depth - 1)

        # Most of the latency on long sidebars is IPC. Read the role and
        # children together, retaining the result for borrowed child refs.
        create_array = api("CFArrayCreate", ptr, ptr, ct.POINTER(ptr), size, ptr)
        copy_many = api("AXUIElementCopyMultipleAttributeValues", integer, ptr, ptr, ct.c_uint, ct.POINTER(ptr))
        keys = own(create_array(None, (ptr * 2)(symbol("AXRole"), symbol("AXChildren")), 2, None))

        def scan(node, depth, *, stop_at_web=False):
            _require(node and time.monotonic() < deadline)
            refs = ptr()
            if copy_many(node, keys, 0, ct.byref(refs)) or not refs.value:
                role_name = value(node)
                yield node, role_name
                if stop_at_web and role_name == "AXWebArea":
                    return
                kids = children(node) if depth else []
            else:
                refs = own(refs.value)
                _require(kind(refs) == array_type and count(refs) == 2)
                role, child_array = member(refs, 0), member(refs, 1)
                _require(role and kind(role) == string_type and read(role, buf, len(buf), 0x08000100))
                role_name = buf.value.decode()
                yield node, role_name
                if not depth or (stop_at_web and role_name == "AXWebArea"):
                    return
                if child_array and kind(child_array) == array_type:
                    _require(count(child_array) <= 512)
                    kids = [member(child_array, i) for i in range(count(child_array))]
                else:
                    kids = children(node)
            for child in kids:
                yield from scan(child, depth - 1, stop_at_web=stop_at_web)

        def one(nodes):
            items = list(nodes)
            _require(len(items) <= 1)
            return items[0] if items else None

        app = own(api("AXUIElementCreateApplication", ptr, integer)(pid))
        api("AXUIElementSetMessagingTimeout", integer, ptr, ct.c_float)(app, .12)
        window = one(children(app, "AXWindows"))
        _require(window and check_flag(window, "AXMinimized", False))
        route = r"(?:c/[a-f0-9-]{36})?" if draft else "c/" + re.escape(cid)
        pattern = r"http://127\.0\.0\.1:\d+/" + route + r"\?project=[a-f0-9-]{36}"
        web = one(n for n, role in scan(window, 12, stop_at_web=True) if role == "AXWebArea"
                  and re.fullmatch(pattern, value(n, "AXURL") or ""))
        _require(web)
        url = value(web, "AXURL")
        nodes = list(scan(web, 46))
        editor = one(n for n, role in nodes if role == "AXTextArea" and label(n) == "消息输入框")
        prefix = "选择模型，当前："
        picker = one(n for n, role in nodes if role == "AXPopUpButton" and label(n).startswith(prefix))
        _require(editor and picker)
        bar = attr(picker, "AXParent")
        def contents():
            raw = value(editor, "AXValue")
            # Electron may keep a lone newline in AXValue while the actual
            # editable text is exposed only by a nested AXStaticText.
            if raw in ("", "\n"):
                pieces = [value(n, "AXValue") for n, r in scan(editor, 8) if r == "AXStaticText"]
                if any(v is None for v in pieces) or len(pieces) > 1:
                    return None
                return pieces[0] if pieces else ""
            return raw

        def selected_model():
            return re.split(r"[.。] ?适用于 /btw ", label(picker), maxsplit=1)[0]

        if draft:
            # The URL includes both the current chat and project. Never route
            # from the sidebar title or a remembered draft in another chat.
            text = contents()
            if (not text or len(text) > 32768 or not text.strip()
                    or not one(n for n, r in nodes if r == "AXButton" and label(n) == "发送消息")
                    or any(r == "AXButton" and label(n) == "停止生成" for n, r in nodes)
                    or any(r == "AXGroup" and label(n).startswith(prefix) for n, r in nodes)):
                return "idle"
            original = selected_model()[len(prefix):]
            decision = draft(url, text, original)
            if not decision:
                return "observed"
            family, effort, live = decision
        else:
            body = one(n for n, role in nodes if role == "AXStaticText" and value(n, "AXValue") == text)
            _require(body)

        def current(expected=""):
            _require(value(web, "AXURL") == url and (live() if draft else value(body, "AXValue") == text)
                     and matches(picker, "AXWindow", window) and matches(editor, "AXWindow", window)
                     and contents() == (text if draft else expected) and check_flag(window, "AXMinimized", False))
            return selected_model()

        def find(parent, role, start):
            return one(n for n in walk(parent, 5) if value(n) == role and label(n).startswith(start))

        def wait_for(find_item):
            while True:
                _require(current() == prefix + original)
                item = find_item()
                if item:
                    return item
                time.sleep(.012)

        def focused():
            return (len(children(app, "AXWindows")) == 1 and matches(app, "AXFocusedWindow", window)
                    and check_flag(editor, "AXFocused", True) and matches(app, "AXFocusedUIElement", editor))

        def deliver(switched):
            nonlocal outcome, deadline
            outcome = "selected" if switched else "matched"
            if not handoff:
                return outcome
            command, enabled, timing, started = handoff
            if switched:
                timing["selectedMs"] = round((time.monotonic() - started) * 1000)
            timing["path"] = "ax-queue" if switched else "ax-preselected"
            until = started + 5.9
            deadline = min(until, time.monotonic() + .48)
            _require(enabled() and current() == wanted and time.monotonic() + 1.25 < until)
            _require(matches(bar, "AXWindow", window) and not find(bar, "AXGroup", prefix))
            _require(not find(bar, "AXButton", "发送消息"))
            _require(focus(editor, symbol("AXFocused"), ptr.in_dll(ax, "kCFBooleanTrue")) == 0)

            while not focused():
                _require(current() == wanted)
                time.sleep(.012)
            send_text = api("CGEventKeyboardSetUnicodeString", None, ptr, size, ct.c_char_p)
            raw = command.encode("utf-16-le")
            pair = [own(key(None, 0, down)) for down in (True, False)]
            for event in pair:
                flags(event, 0)
                send_text(event, len(raw) // 2, raw)
            # This path can only insert the plugin's one-time control. It
            # never types the task, uses the clipboard or posts Return.
            _require(enabled() and current() == wanted and focused() and time.monotonic() + 1.1 < until)
            outcome = "input"
            for event in pair:
                post(pid, event)
            deadline = min(until, time.monotonic() + .7)
            try:
                while True:
                    _require(value(web, "AXURL") == url and value(body, "AXValue") == text)
                    content = contents()
                    _require(content in ("", command))
                    if content == command:
                        button = one(n for n, r in scan(bar, 8) if r == "AXButton"
                                     and label(n) in ("发送消息", "加入队列", "将消息加入队列",
                                                      "排队发送消息", "排队发送", "消息排队", "消息加入队列"))
                        if button:
                            break
                    time.sleep(.014)
                _require(matches(button, "AXWindow", window) and check_flag(button, "AXEnabled", True))
                _require(enabled() and current(command) == wanted and focused())
                outcome = "receipt"
                _require(press(button, symbol("AXPress")) == 0)
                deadline = min(until, time.monotonic() + 1.35)
                while True:
                    _require(value(web, "AXURL") == url and selected_model() == wanted)
                    if contents() == "":
                        receipt = one(n for n, r in scan(web, 46)
                                      if r == "AXStaticText" and value(n, "AXValue") == command)
                        if receipt and contents() == "" and value(web, "AXURL") == url:
                            outcome = "queued"
                            return outcome
                    time.sleep(.018)
            finally:
                if outcome != "queued":
                    deadline = min(until + .4, time.monotonic() + .38)
                    clear_control(command, timing)

        def clear_control(command, timing):
            # No Select All, no blind Delete. Recheck the whole field and
            # the selected range after asking AX to select this exact token.
            if not handoff[1]() or contents() != command or not focused() or current(command) != wanted:
                return

            class Span(ct.Structure):
                _fields_ = [("start", size), ("length", size)]

            make = api("AXValueCreate", ptr, integer, ptr)
            span = own(make(4, ct.byref(Span(0, len(command.encode("utf-16-le")) // 2))))
            _require(focus(editor, symbol("AXSelectedTextRange"), span) == 0)
            pair = [own(key(None, 51, down)) for down in (True, False)]
            while value(editor, "AXSelectedText") != command:
                _require(current(command) == wanted and focused())
                time.sleep(.01)
            for event in pair:
                flags(event, 0)
            _require(handoff[1]() and focused() and current(command) == wanted
                     and value(editor, "AXSelectedText") == command)
            for event in pair:
                post(pid, event)
            while contents() == command:
                time.sleep(.012)
            if value(web, "AXURL") == url and contents() == "":
                timing["cleared"] = True

        wanted = prefix + family + " " + effort
        group = one(n for n, role in nodes if role == "AXGroup" and label(n).startswith(prefix))
        if group:
            _require(handoff and not cleanup and not confirm_only and claim_menu
                     and current() == prefix + original and matches(group, "AXWindow", window)
                     and re.split(r"[.。] ?适用于 /btw ", label(group), maxsplit=1)[0] == prefix + original
                     and claim_menu(url))
            handoff[2]["adoptedMenu"] = True
        else:
            _require(not find(bar, "AXGroup", prefix))
        if cleanup:
            clear_control(handoff[0], handoff[2])
            return "checked"
        if not draft and current() == wanted:
            return deliver(confirm_only)
        if confirm_only:
            return "selection"
        _require(current() == prefix + original)
        deadline = time.monotonic() + 1.15
        outcome = "menu"
        if not group:
            _require(press(picker, symbol("AXPress")) == 0)
            if draft:
                outcome = "draft-menu"
            group = wait_for(lambda: find(bar, "AXGroup", prefix))
        option = wait_for(lambda: find(group, "AXMenuItem", family + " "))
        menu = find(group, "AXMenu", family + " ")
        if not menu:
            _require(focus(option, symbol("AXFocused"), ptr.in_dll(ax, "kCFBooleanTrue")) == 0)
            wait_for(lambda: check_flag(option, "AXFocused", True))
            down, up = own(key(None, 124, True)), own(key(None, 124, False))
            flags(down, 0)
            flags(up, 0)
            _require(len(children(app, "AXWindows")) == 1 and matches(app, "AXFocusedWindow", window)
                     and matches(option, "AXWindow", window) and current() == prefix + original
                     and check_flag(option, "AXFocused", True))
            post(pid, down)
            post(pid, up)
            menu = wait_for(lambda: find(group, "AXMenu", family + " "))
        choice = wait_for(lambda: one(n for n in walk(menu, 5)
                                      if value(n) == "AXMenuItem" and label(n) == effort))
        _require(matches(choice, "AXWindow", window) and label(menu).startswith(family + " ")
                 and current() == prefix + original)
        outcome = "selection"
        _require(press(choice, symbol("AXPress")) == 0)
        if handoff:
            deadline = time.monotonic() + .75
        while current() != prefix + family + " " + effort or value(group):
            time.sleep(.012)
        return deliver(True)
    except (_Stop, AttributeError, OSError, ValueError, ct.ArgumentError):
        return outcome
    finally:
        for ref in reversed(owned):
            release(ref)
