import AppKit
import ApplicationServices
import Security

// Only a freshly observed empty composer may start an automatic selection.
// No keyboard monitor, clipboard access, synthetic text, global AX search or Send action.
struct DraftGate {
    enum Step: Equatable { case idle, ready, wait, inspect, manual }
    private var initial: String?
    private var bytes = Data()
    private var stableSince: TimeInterval = 0
    private var consumed = false
    private var wasEmpty = false
    private var pendingSince: TimeInterval?

    mutating func observe(_ input: Data, selected: String, now: TimeInterval, sendReady: Bool = true) -> Step {
        if input.isEmpty && sendReady {
            pendingSince = nil
            if !wasEmpty {
                initial = selected
                consumed = false
                bytes.removeAll()
            }
            wasEmpty = true
            if selected != initial { consumed = true }
            return consumed ? .manual : .ready
        }
        if sendReady { wasEmpty = false }
        guard let initial else { return .idle }
        if initial != selected { consumed = true }
        if let pendingSince, now - pendingSince > 1.2 { consumed = true }
        if consumed { return .manual }
        if !sendReady {
            // Never count a partial AX update toward the stable-input interval.
            if pendingSince == nil { pendingSince = now }
            bytes.removeAll()
            return .wait
        }
        pendingSince = nil
        if bytes != input {
            bytes = input
            stableSince = now
            return .wait
        }
        guard now - stableSince >= 1.8 else { return .wait }
        consumed = true
        bytes.removeAll()
        return .inspect
    }
}

private typealias Element = AXUIElement

private func attribute(_ item: Element, _ name: String) -> CFTypeRef? {
    var result: CFTypeRef?
    guard AXUIElementCopyAttributeValue(item, name as CFString, &result) == .success else { return nil }
    return result
}
private func element(_ item: Element, _ field: String) -> Element? {
    guard let value = attribute(item, field), CFGetTypeID(value) == AXUIElementGetTypeID() else { return nil }
    return (value as! Element)
}
private func children(_ item: Element) -> [Element] {
    (attribute(item, kAXChildrenAttribute) as? [Element]) ?? []
}
private func nameOf(_ item: Element) -> String {
    for key in [kAXDescriptionAttribute, kAXTitleAttribute, "AXLabel"] {
        if let s = attribute(item, key) as? String, !s.isEmpty { return s }
    }
    return ""
}
private func role(_ item: Element) -> String { attribute(item, kAXRoleAttribute) as? String ?? "" }
private func actions(_ item: Element) -> [String] {
    var list: CFArray?
    guard AXUIElementCopyActionNames(item, &list) == .success else { return [] }
    return list as? [String] ?? []
}
private func rangeOf(_ item: Element, _ key: String) -> CFRange? {
    guard let raw = attribute(item, key), CFGetTypeID(raw) == AXValueGetTypeID() else { return nil }
    let value = raw as! AXValue
    var range = CFRange()
    guard AXValueGetType(value) == .cfRange, AXValueGetValue(value, .cfRange, &range) else { return nil }
    return range
}
private func unique(_ matches: [Element]) -> Element? { matches.count == 1 ? matches[0] : nil }

private enum Stop: Error { case host, project, field, unsupported, editing, pendingSend, interrupted, menu, verify }
private struct Target: Equatable {
    let model: String
    let effort: String
    var label: String { model + " " + effort }
    static let models = ["Gemini Neon", "Gemini Helium", "Gemini Hydrogen", "Gemini Carbon"]
    static let levels = ["低", "中", "高", "极高"]
    static func parse(_ text: String) -> Self? {
        for m in models {
            for e in levels where text == m + " " + e { return Self(model: m, effort: e) }
        }
        return nil
    }
}

@MainActor private final class HostGuard {
    static let verifiedVersion = "2.43.1"
    private var verified: NSRunningApplication?
    func foreground() throws -> NSRunningApplication {
        guard let app = NSWorkspace.shared.frontmostApplication, !app.isTerminated,
              app.bundleIdentifier == "com.google.antigravity",
              app.bundleURL?.path == "/Applications/Antigravity.app" else { throw Stop.host }
        if verified == nil || verified?.isTerminated != false || verified?.processIdentifier != app.processIdentifier {
            guard let url = app.bundleURL, let bundle = Bundle(url: url),
                  bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == Self.verifiedVersion else {
                throw Stop.unsupported
            }
            var code: SecCode?
            var requirement: SecRequirement?
            let info = [kSecGuestAttributePid as String: app.processIdentifier] as CFDictionary
            let rule = "anchor apple generic and identifier \"com.google.antigravity\" and certificate leaf[subject.OU] = \"EQHXZ8M8AV\""
            guard SecCodeCopyGuestWithAttributes(nil, info, [], &code) == errSecSuccess, let code,
                  SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess, let requirement,
                  SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { throw Stop.unsupported }
            verified = app
        }
        return app
    }
}

@MainActor private struct Draft {
    let app: Element
    let window: Element
    let web: Element
    let bar: Element
    let editor: Element
    let pid: pid_t
    let location: URL
    let text: String
    let selected: Target
    let guardHost: HostGuard
    private(set) var sendReady = true
    var isEmpty: Bool { text.isEmpty || text == "\n" || text == "\r" }
    static let prefix = "选择模型，当前："
    static func url(_ web: Element) -> URL? {
        let value = attribute(web, kAXURLAttribute)
        if let url = value as? URL { return url }
        return (value as? String).flatMap(URL.init(string:))
    }
    static func popup(_ item: Element) -> Bool {
        [kAXPopUpButtonRole, kAXButtonRole, "AXMenuButton"].contains(role(item))
    }
    static func selector(_ bar: Element) -> Element? {
        unique(children(bar).filter { popup($0) && nameOf($0).hasPrefix(prefix) })
    }
    static func projectControl(_ bar: Element) -> Element? {
        // Chromium exposes project/branch in a separate sibling toolbar on macOS.
        guard let region = element(bar, kAXParentAttribute) else { return nil }
        let peers = children(region)
        guard peers.count <= 6 else { return nil }
        let neighbors = peers.filter { !CFEqual($0, bar) }.flatMap(children)
        guard neighbors.count <= 12 else { return nil }
        return unique((children(bar) + neighbors + neighbors.flatMap(children)).filter {
            popup($0) && nameOf($0).hasPrefix("选择项目，当前：")
        })
    }
    static func read(_ guardHost: HostGuard, allowPending: Bool = false) throws -> Draft {
        let pid = try guardHost.foreground().processIdentifier
        let app = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(app, 0.24)
        guard let window = element(app, kAXFocusedWindowAttribute),
              let field = element(app, kAXFocusedUIElementAttribute),
              [kAXTextAreaRole, kAXTextFieldRole].contains(role(field)),
              nameOf(field) == "消息输入框" else { throw Stop.field }
        var ancestor = field
        var web: Element?
        var bar: Element?
        // The AX tree has more structural groups than the flattened desktop tool view.
        for _ in 0..<32 {
            guard let parent = element(ancestor, kAXParentAttribute) else { break }
            ancestor = parent
            if role(parent) == "AXWebArea" { web = parent; break }
            if bar == nil, Draft.selector(parent) != nil { bar = parent }
        }
        guard let web, let url = url(web), url.scheme == "http", url.host == "127.0.0.1",
              url.path == "/", let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let query = parts.queryItems, query.count == 1, query[0].name == "project",
              query[0].value == "e1e8fd4d-a81a-4623-91eb-14ce4dd71b83" else { throw Stop.project }
        guard let bar, let button = selector(bar) else { throw Stop.unsupported }
        guard let projectButton = projectControl(bar), nameOf(projectButton) == "选择项目，当前：agy-pilot" else {
            throw Stop.project
        }
        let current = String(nameOf(button).dropFirst(prefix.count))
        guard let selected = Target.parse(current) else { throw Stop.unsupported }
        var draft = Draft(app: app, window: window, web: web, bar: bar, editor: field, pid: pid,
                          location: url, text: try readText(field), selected: selected, guardHost: guardHost)
        do { try draft.verify(requireEditor: true) }
        catch Stop.pendingSend where allowPending && draft.popupRoot() == nil {
            draft.sendReady = false
        }
        return draft
    }
    static func readText(_ field: Element) throws -> String {
        guard let text = attribute(field, kAXValueAttribute) as? String,
              text.utf8.count <= AdvisorProcess.inputLimit,
              let caret = rangeOf(field, kAXSelectedTextRangeAttribute),
              caret.length == 0,
              caret.location == text.utf16.count || (caret.location == 0 && (text == "\n" || text == "\r")),
              (rangeOf(field, "AXMarkedTextRange")?.length ?? 0) == 0,
              !text.contains("\u{fffc}") else { throw Stop.editing }
        return text
    }
    func verify(requireEditor: Bool = false, original: Bool = true) throws {
        guard try guardHost.foreground().processIdentifier == pid,
              let win = element(app, kAXFocusedWindowAttribute), CFEqual(win, window),
              Self.url(web) == location, let project = Self.projectControl(bar),
              nameOf(project) == "选择项目，当前：agy-pilot", let selector = Self.selector(bar),
              !original || nameOf(selector) == Self.prefix + selected.label,
              let draft = attribute(editor, kAXValueAttribute) as? String,
              (rangeOf(editor, "AXMarkedTextRange")?.length ?? 0) == 0 else { throw Stop.interrupted }
        // Rich context, slash-command chips and attachments are outside the verified surface.
        let controls = children(bar)
        let sends = controls.filter { role($0) == kAXButtonRole && nameOf($0) == "发送消息" }
        guard controls.count <= 8 else { throw Stop.unsupported }
        for child in controls {
            let label = nameOf(child)
            if ["移除", "删除附件", "取消上传", "移除上下文", "移除附件", "取消计划"].contains(where: label.hasPrefix)
                || label.contains("/plan") || label.contains("已附加") { throw Stop.unsupported }
        }
        guard sends.count <= 1 else { throw Stop.unsupported }
        if requireEditor {
            guard let field = element(app, kAXFocusedUIElementAttribute), CFEqual(field, editor) else {
                throw Stop.interrupted
            }
            // AXValue and the Send button update separately. Recheck after reading the toolbar.
            guard try Self.readText(field).utf8.elementsEqual(text.utf8) else { throw Stop.pendingSend }
        }
        guard draft.utf8.elementsEqual(text.utf8), sends.count == (isEmpty ? 0 : 1) else {
            throw Stop.pendingSend
        }
    }
    func sameEditor(as other: Draft) -> Bool {
        pid == other.pid && location == other.location && CFEqual(editor, other.editor) && CFEqual(window, other.window)
    }
}

@MainActor private extension Draft {
    // Search just the model popup, never sibling chat content or application menus.
    func popupRoot() -> Element? {
        // The owned popup is nested inside presentation groups immediately after its trigger.
        let items = children(bar)
        guard let index = items.firstIndex(where: {
            Self.popup($0) && nameOf($0) == Self.prefix + selected.label
        }), index + 1 < items.count else { return nil }
        var layer = [items[index + 1]]
        for _ in 0..<4 {
            let matches = layer.filter { role($0) == kAXGroupRole && nameOf($0) == Self.prefix + selected.label
                && actions($0).contains(kAXCancelAction) }
            if !matches.isEmpty { return unique(matches) }
            layer = layer.filter { role($0) == kAXGroupRole }.flatMap(children)
            if layer.count > 8 { break }
        }
        return nil
    }
    func menuItems(_ root: Element) -> [Element] {
        var seen = [root]
        var pending = [root]
        for _ in 0..<6 {
            pending = pending.flatMap(children)
            if seen.count + pending.count > 100 { return [] }
            seen += pending
        }
        return seen
    }
    func perform(_ action: String, on target: Element, root: Element? = nil) throws {
        guard actions(target).contains(action), (attribute(target, kAXEnabledAttribute) as? Bool) != false else {
            throw Stop.menu
        }
        if let root {
            guard let current = popupRoot(), CFEqual(root, current),
                  menuItems(root).contains(where: { CFEqual(target, $0) }) else { throw Stop.menu }
        } else {
            guard let button = Self.selector(bar), CFEqual(target, button), popupRoot() == nil else { throw Stop.menu }
        }
        try verify(requireEditor: root == nil)
        guard AXUIElementPerformAction(target, action as CFString) == .success else { throw Stop.menu }
    }
    func settle() async throws {
        try await Task.sleep(nanoseconds: 145_000_000)
        try Task.checkCancellation()
    }
    // Chromium reports AXShowMenu for these rows but does not expand the effort submenu.
    // Focus and navigation are bound to the validated popup of this single process.
    func expandEffort(_ row: Element, in root: Element, stillActive: () -> Bool) async throws {
        try verify()
        guard let current = popupRoot(), CFEqual(current, root), role(row) == kAXMenuItemRole,
              menuItems(current).contains(where: { CFEqual($0, row) }),
              let before = element(app, kAXFocusedUIElementAttribute),
              menuItems(current).contains(where: { CFEqual($0, before) }),
              AXUIElementSetAttributeValue(row, kAXFocusedAttribute as CFString, kCFBooleanTrue) == .success
        else { throw Stop.menu }
        try await settle()
        guard stillActive(), let menu = popupRoot(), CFEqual(menu, root),
              let focused = element(app, kAXFocusedUIElementAttribute), CFEqual(focused, row),
              menuItems(menu).contains(where: { CFEqual($0, row) }),
              let down = CGEvent(keyboardEventSource: nil, virtualKey: 124, keyDown: true),
              let up = CGEvent(keyboardEventSource: nil, virtualKey: 124, keyDown: false) else { throw Stop.menu }
        down.flags = []
        up.flags = []
        try verify()
        guard let last = element(app, kAXFocusedUIElementAttribute), CFEqual(last, row) else { throw Stop.menu }
        down.postToPid(pid)
        up.postToPid(pid)
        try await settle()
        try verify()
    }
    func choose(_ desired: Target, stillActive: () -> Bool) async throws {
        guard stillActive() else { throw Stop.interrupted }
        guard desired != selected, let button = Self.selector(bar) else { throw Stop.interrupted }
        try perform(kAXPressAction, on: button)
        try await settle()
        try verify()
        guard let root = popupRoot() else { throw Stop.menu }
        var finished = false
        defer {
            if !finished, (try? verify()) != nil, let current = popupRoot(), CFEqual(root, current) {
                _ = AXUIElementPerformAction(root, kAXCancelAction as CFString)
            }
        }
        let rows = menuItems(root).filter { row in
            let name = nameOf(row)
            return role(row) == kAXMenuItemRole && (name == desired.model || name.hasPrefix(desired.model + " "))
                && actions(row).contains(kAXPressAction)
        }
        guard let row = unique(rows) else { throw Stop.menu }
        let rowText = nameOf(row).split(separator: " ").map(String.init)
        let preset = Set(rowText + children(row).map(nameOf)).intersection(Target.levels)
        guard preset.count == 1 else { throw Stop.menu }
        guard stillActive() else { throw Stop.interrupted }
        if !preset.contains(desired.effort) {
            // Never press a model with an incompatible default. No blind key navigation.
            try await expandEffort(row, in: root, stillActive: stillActive)
        }
        // The effort submenu is a sibling of its row, labeled with the owning model.
        let submenus = menuItems(root).filter { role($0) == kAXMenuRole }
        guard stillActive() else { throw Stop.interrupted }
        if !submenus.isEmpty {
            guard let submenu = unique(submenus), nameOf(submenu).hasPrefix(desired.model + " ") else { throw Stop.menu }
            let options = menuItems(submenu)
            guard options.contains(where: { role($0) == kAXStaticTextRole &&
                      (attribute($0, kAXValueAttribute) as? String) == "思考力度" }),
                  let option = unique(options.filter { role($0) == kAXMenuItemRole &&
                      nameOf($0) == desired.effort && actions($0).contains(kAXPressAction) }) else { throw Stop.menu }
            try perform(kAXPressAction, on: option, root: root)
        } else if preset.contains(desired.effort) {
            try perform(kAXPressAction, on: row, root: root)
        } else { throw Stop.menu }
        try await settle()
        try verify(original: false)
        guard let selector = Self.selector(bar), nameOf(selector) == Self.prefix + desired.label else {
            throw Stop.verify
        }
        finished = true
    }
}

#if !GATE_TEST
@MainActor private final class NativePilot: NSObject, NSApplicationDelegate {
    private let host = HostGuard()
    private var item: NSStatusItem!
    private var gate = DraftGate()
    private var draft: Draft?
    private var planHint: Draft?
    private var undo: (Draft, Target)?
    private var timer: Timer?
    private var busy = false
    private var active = false
    private var generation = 0
    private var lastStatus = ""
    private var undoUntil: TimeInterval?
    private var now: TimeInterval { ProcessInfo.processInfo.systemUptime }
    private var toggleItem: NSMenuItem!
    private var scopeItem: NSMenuItem!
    private var restoreItem: NSMenuItem!
    private var statusLine: NSMenuItem!

    private func status(_ message: String) {
        if message == lastStatus { return }
        lastStatus = message
        if CommandLine.arguments.contains("--trial") {
            // Only fixed state labels and validated model names. No user content.
            print(message)
            fflush(stdout)
        }
        let activeTitle = planHint == nil ? "AGY ✓" : "AGY /plan"
        item.button?.title = AXIsProcessTrusted() ? (active ? activeTitle : "AGY Ⅱ") : "AGY !"
        item.button?.toolTip = message
        statusLine.title = message
    }
    private func add(_ title: String, _ action: Selector?, _ menu: NSMenu) -> NSMenuItem {
        let entry = NSMenuItem(title: title, action: action, keyEquivalent: "")
        entry.target = self
        menu.addItem(entry)
        return entry
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.autoenablesItems = false
        statusLine = add("", nil, menu)
        statusLine.isEnabled = false
        _ = add("请求辅助功能权限", #selector(requestAccess), menu)
        toggleItem = add("启用当前试验", #selector(toggle), menu)
        scopeItem = add("仅限 agy-pilot 新对话", nil, menu)
        scopeItem.isEnabled = false
        scopeItem.state = .on
        restoreItem = add("恢复此草稿上一次选择", #selector(restore), menu)
        restoreItem.isEnabled = false
        menu.addItem(.separator())
        _ = add("退出", #selector(quit), menu)
        item.menu = menu
        active = CommandLine.arguments.contains("--trial") && AXIsProcessTrusted()
        if CommandLine.arguments.contains("--trial") {
            Timer.scheduledTimer(withTimeInterval: 180, repeats: false) { _ in
                Task { @MainActor in NSApp.terminate(nil) }
            }
        }
        if CommandLine.arguments.contains("--request-access"), !AXIsProcessTrusted() { requestAccess() }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 0.45, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
    }
    private func refresh() {
        toggleItem.title = active ? "暂停自动选型" : "启用自动选型（试验）"
        status(AXIsProcessTrusted() ? (active ? "等待新的空白对话" : "已暂停，不读取输入") : "需要为 AGY Pilot 授予辅助功能权限")
    }
    private func reset() {
        gate = DraftGate()
        draft = nil
        planHint = nil
        undo = nil
        restoreItem.isEnabled = false
        undoUntil = nil
        generation += 1
    }
    @objc private func requestAccess() {
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
    }
    @objc private func toggle() {
        guard AXIsProcessTrusted() else { requestAccess(); return }
        active.toggle()
        reset()
        refresh()
    }
    @objc private func quit() {
        reset()
        NSApp.terminate(nil)
    }
    @objc private func restore() {
        guard undo != nil else { return }
        undoUntil = now + 8
        status("请在 8 秒内回到原草稿")
    }
    private func tick() {
        guard !busy else { return }
        guard AXIsProcessTrusted(), active else {
            if active { active = false; reset() }
            refresh()
            return
        }
        if let deadline = undoUntil, now >= deadline { undoUntil = nil }
        do {
            let next = try Draft.read(host, allowPending: draft != nil && undo == nil)
            if let old = draft, !old.sameEditor(as: next) { reset() }
            if let hint = planHint {
                if next.sendReady && hint.sameEditor(as: next) && hint.selected == next.selected &&
                   hint.text.utf8.elementsEqual(next.text.utf8) { return }
                planHint = nil
                status("草稿或选择已变更，保持当前")
            }
            if let (previous, applied) = undo, undoUntil != nil, previous.sameEditor(as: next),
               previous.text.utf8.elementsEqual(next.text.utf8), applied == next.selected {
                reset()
                run(next, restoring: previous.selected)
                return
            }
            if let (previous, applied) = undo {
                if previous.sameEditor(as: next) && applied == next.selected &&
                   previous.text.utf8.elementsEqual(next.text.utf8) { return }
                reset()
            }
            if next.isEmpty && next.sendReady { draft = next }
            switch gate.observe(next.isEmpty ? Data() : Data(next.text.utf8), selected: next.selected.label,
                                now: now, sendReady: next.sendReady) {
            case .inspect: run(next)
            case .ready: status("就绪 · 等待输入")
            case .idle: status("已有草稿，保持当前")
            case .wait: status(next.sendReady ? "等待输入稳定" : "等待输入框控件更新")
            case .manual:
                if lastStatus == "等待输入框控件更新" { status("未能核对原生控件，保持当前") }
            }
        } catch {
            reset()
            switch error {
            case Stop.host: status("等待前台 Antigravity")
            case Stop.project: status("仅处理选定项目的空白新对话")
            case Stop.field: status("等待原生消息输入框")
            case Stop.editing: status("输入法、选区或正文状态未知，保持当前")
            default: status("未能核对原生控件，保持当前")
            }
        }
    }
    private func run(_ value: Draft, restoring: Target? = nil) {
        busy = true
        let stamp = generation
        Task {
            defer { busy = false }
            do {
                let choice: Target
                if let restoring {
                    choice = restoring
                } else {
                    guard let script = Bundle.main.url(forResource: "advisor", withExtension: "py") else { throw Stop.unsupported }
                    let task = value.text
                    let outcome = await Task.detached {
                        AdvisorProcess.run(task: task, host: .antigravity, script: script)
                    }.value
                    guard stamp == generation, active, AXIsProcessTrusted() else { return }
                    guard case let .recommendation(rec) = outcome else {
                        status("无法完成本地判断，保持当前")
                        return
                    }
                    let target = Target.parse(rec.model + " " + rec.effort)
                    if rec.mode.hasPrefix("/plan") {
                        try value.verify(requireEditor: true)
                        planHint = value
                        let suggestion = target.map { " · " + $0.label } ?? ""
                        status("建议手选 /plan" + suggestion + "（未切换）")
                        return
                    }
                    guard rec.candidate == true, let next = target else {
                        status("条件不足，保持当前")
                        return
                    }
                    choice = next
                }
                try value.verify(requireEditor: true)
                guard value.selected != choice else { status("当前选择合适"); return }
                try await value.choose(choice) { self.generation == stamp && self.active && AXIsProcessTrusted() }
                guard generation == stamp, active else { return }
                if restoring == nil {
                    undo = (value, choice)
                    restoreItem.isEnabled = true
                }
                status("已核对 " + choice.label)
            } catch {
                status(error as? Stop == .verify ? "未确认改档结果，请核对原生选择器" : "未能安全匹配控件，请手选")
            }
        }
    }
}

@main private enum Entry {
    @MainActor static func main() {
        if CommandLine.arguments.contains("--access-check") {
            print(AXIsProcessTrusted() ? "trusted" : "not-trusted")
            return
        }
        let app = NSApplication.shared
        let delegate = NativePilot()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }
}
#endif
