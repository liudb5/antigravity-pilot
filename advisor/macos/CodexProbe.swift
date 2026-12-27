import AppKit
import ApplicationServices
import Security

enum CodexMarker {
  static let text = "PILOT-AX-5719"

  // Chromium may count the final paragraph break. It must not count as user input.
  static func check(count: Int?, selection: CFRange?, value: () -> String?) -> String {
    guard let count, let selection else { return "missing-metadata" }
    guard selection.length == 0 else { return "selection-active" }
    if (count == 0 || count == 1) && selection.location == 0 { return "at-start-short" }
    let length = text.utf16.count
    guard count == length || count == length + 1 else { return "wrong-length" }
    guard selection.location == length else { return "wrong-caret" }
    guard let actual = value(), actual.utf16.count == count,
      actual == text || actual == text + "\n"
    else { return "no-marker" }
    return "matched"
  }
}

// These signatures are specific to the signed build pinned by appID below.
enum CodexHome {
  static func isHome(editor: [String], bar: [String]) -> Bool {
    editor.contains("ProseMirror") && bar.contains("ComposerLayoutBody-uBBf1A")
      && bar.contains("ComposerSurface-kBJVbE") && bar.contains("HomeDefaultSurface-TqUksh")
  }

  static func projectLabel(_ labels: [String]) -> Bool {
    labels.contains("agy-pilot") || labels.contains("/Users/liudb/WorkSpace/agy-pilot")
  }

  static func empty(count: Int?, selection: CFRange, value: () -> String?) -> Bool {
    guard selection.location == 0, selection.length == 0, count == 0 || count == 1,
      let content = value() else { return false }
    return (count == 0 && content.isEmpty) || (count == 1 && content == "\n")
  }

  struct Layer {
    let frame: CGRect
    let sameProcess: Bool
    var dockInterior: CGRect? = nil
  }

  // WindowServer orders layers front to back. An overlay can cover an active app.
  static func visibility(window: CGRect, controls: [CGRect], layers: [Layer]) -> String {
    guard !window.isEmpty, !controls.isEmpty,
      controls.allSatisfy({ !$0.isEmpty && window.contains($0) })
    else { return "bounds-unknown" }
    let matches = layers.indices.filter { layers[$0].sameProcess && layers[$0].frame == window }
    guard matches.count == 1, let index = matches.first else { return "window-unknown" }
    for layer in layers.prefix(index) where controls.contains(where: layer.frame.intersects) {
      if let interior = layer.dockInterior, controls.allSatisfy({ interior.contains($0) }) {
        continue
      }
      return "obscured"
    }
    return "visible"
  }
}

// Standalone, user-armed diagnostic. No actions, event injection or permission request.
private typealias AX = AXUIElement
private func attr(_ el: AX, _ key: String) -> CFTypeRef? {
  var result: CFTypeRef?
  return AXUIElementCopyAttributeValue(el, key as CFString, &result) == .success ? result : nil
}
private func node(_ el: AX, _ key: String) -> AX? {
  guard let v = attr(el, key), CFGetTypeID(v) == AXUIElementGetTypeID() else { return nil }
  return (v as! AX)
}
private func children(_ el: AX) -> [AX] {
  (attr(el, kAXChildrenAttribute) as? [AX]) ?? []
}
private func role(_ el: AX) -> String {
  let r = attr(el, kAXRoleAttribute) as? String ?? ""
  return [
    "AXButton", "AXPopUpButton", "AXRadioButton", "AXTextArea", "AXTextField", "AXGroup",
    "AXWebArea", "AXWindow", "AXToolbar", "AXCheckBox", "AXMenuButton", "AXComboBox",
    "AXStaticText", "AXScrollArea",
  ].contains(r) ? r : "other"
}
private func appID(_ a: NSRunningApplication) -> Bool {
  guard a.bundleIdentifier == "com.openai.codex", let url = a.bundleURL,
    url.path == "/Applications/ChatGPT.app",
    Bundle(url: url)?.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
      == "26.1218.51550"
  else { return false }
  var code: SecCode?
  var requirement: SecRequirement?
  let info = [kSecGuestAttributePid as String: a.processIdentifier] as CFDictionary
  let rule =
    "anchor apple generic and identifier \"com.openai.codex\" and certificate leaf[subject.OU] = \"2DC432GLL2\""
  return SecCodeCopyGuestWithAttributes(nil, info, [], &code) == errSecSuccess && code != nil
    && SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess
    && requirement != nil && SecCodeCheckValidity(code!, [], requirement) == errSecSuccess
}
private func labelClass(_ el: AX) -> String {
  let labels = [kAXTitleAttribute, kAXDescriptionAttribute, "AXLabel"].compactMap {
    attr(el, $0) as? String
  }
  let tags = [
    "agy-pilot", "GPT-6.3", "GPT-6.2", "GPT-6.1", "GPT-6", "Astra", "Sol", "Luna", "Terra", "Light",
    "Medium", "High", "Extra High", "Max", "Ultra", "低", "中", "高", "极高", "模型", "思考", "推理", "计划",
    "默认", "工作区", "发送", "新对话", "新聊天", "Plan", "Default", "Model", "Reasoning", "Effort", "Send",
    "New chat",
  ]
  return tags.filter { tag in labels.contains { $0.localizedCaseInsensitiveContains(tag) } }.joined(
    separator: ",")
}
private func frame(_ element: AX) -> CGRect? {
  guard let p = attr(element, kAXPositionAttribute), let s = attr(element, kAXSizeAttribute),
    CFGetTypeID(p) == AXValueGetTypeID(), CFGetTypeID(s) == AXValueGetTypeID()
  else { return nil }
  var origin = CGPoint.zero, size = CGSize.zero
  guard AXValueGetValue(p as! AXValue, .cgPoint, &origin),
    AXValueGetValue(s as! AXValue, .cgSize, &size) else { return nil }
  return CGRect(origin: origin, size: size)
}

// The Dock can have an entire display as its window frame. Only exclude the
// usable interior for a verified Apple Dock layer on that exact display.
private func dockInterior(pid: pid_t, frame: CGRect) -> CGRect? {
  guard let dock = NSRunningApplication(processIdentifier: pid),
    dock.bundleIdentifier == "com.apple.dock",
    dock.bundleURL?.path == "/System/Library/CoreServices/Dock.app"
  else { return nil }
  let top = CGDisplayBounds(CGMainDisplayID()).maxY
  func toAX(_ box: CGRect) -> CGRect {
    CGRect(x: box.minX, y: top - box.maxY, width: box.width, height: box.height)
  }
  guard let display = NSScreen.screens.first(where: { toAX($0.frame) == frame })
  else { return nil }
  let usable = toAX(display.visibleFrame)
  guard frame.contains(usable), usable != frame else { return nil }
  return usable.insetBy(dx: 10, dy: 10)
}

private func visibility(pid: pid_t, window: AX, controls: [AX]) -> String {
  let boxes = controls.compactMap(frame)
  guard let bounds = frame(window), boxes.count == controls.count,
    let info = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                         kCGNullWindowID) as? [[String: Any]]
  else { return "bounds-unknown" }
  var layers: [CodexHome.Layer] = []
  for row in info {
    if (row[kCGWindowAlpha as String] as? Double) == 0 { continue }
    guard let rect = row[kCGWindowBounds as String] as? NSDictionary,
      let box = CGRect(dictionaryRepresentation: rect),
      let owner = row[kCGWindowOwnerPID as String] as? pid_t
    else { return "window-unknown" }
    let isDockLevel = row[kCGWindowLayer as String] as? Int == Int(CGWindowLevelForKey(.dockWindow))
    let interior = isDockLevel && owner != pid ? dockInterior(pid: owner, frame: box) : nil
    layers.append(.init(frame: box, sameProcess: owner == pid, dockInterior: interior))
  }
  return CodexHome.visibility(window: bounds, controls: boxes, layers: layers)
}

private func homeStatus(field: AX, window: AX, pid: pid_t, selection: CFRange) -> String {
  func classes(_ el: AX) -> [String] { attr(el, "AXDOMClassList") as? [String] ?? [] }
  guard let bar = node(field, kAXParentAttribute),
    CodexHome.isHome(editor: classes(field), bar: classes(bar)) else { return "not-new-chat" }
  // Only inspect the project switcher on the same home form, never the sidebar.
  var form = bar
  for _ in 0..<3 {
    guard let parent = node(form, kAXParentAttribute), role(parent) == "AXGroup"
    else { return "layout-unknown" }
    form = parent
  }
  var picker = form
  for index in [0, 0, 0, 1, 0] {
    let peers = children(picker)
    guard peers.indices.contains(index) else { return "layout-unknown" }
    picker = peers[index]
  }
  let controls = children(bar)
  guard controls.count == 6, CFEqual(controls[0], field),
    role(controls[3]) == "AXPopUpButton", role(picker) == "AXPopUpButton",
    classes(picker).contains("ComposerFooterDropdown-_qnzVx"),
    [kAXTitleAttribute, kAXDescriptionAttribute].contains(where: {
      (attr(picker, $0) as? String)?.contains("切换项目") == true
    }) else { return "layout-unknown" }
  let state = visibility(pid: pid, window: window, controls: [field, picker, controls[3]])
  let names = [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute, "AXLabel"].compactMap {
    attr(picker, $0) as? String
  }
  guard CodexHome.projectLabel(names) else { return "new-chat project-unverified " + state }
  guard state == "visible" else { return "new-chat project-label-match " + state }
  guard [picker, controls[3]].allSatisfy({
    attr($0, kAXExpandedAttribute) as? Bool == false && attr($0, kAXEnabledAttribute) as? Bool == true
  }) else { return "controls-busy" }
  let count = attr(field, kAXNumberOfCharactersAttribute) as? Int
  let blank = CodexHome.empty(count: count, selection: selection) {
    attr(field, kAXValueAttribute) as? String
  }
  return blank ? "new-chat project-label-match visible empty" : "draft-or-editing"
}

private func inspect(checkHome: Bool = false) -> String {
  guard AXIsProcessTrusted() else { return "not-trusted" }
  guard let app = NSWorkspace.shared.frontmostApplication, appID(app) else {
    return "not-foreground"
  }
  let target = AXUIElementCreateApplication(app.processIdentifier)
  AXUIElementSetMessagingTimeout(target, 0.18)
  guard let f = node(target, kAXFocusedUIElementAttribute),
    let win = node(target, kAXFocusedWindowAttribute)
  else { return "no-focus" }
  guard role(f) == "AXTextArea",
    attr(f, kAXSubroleAttribute) as? String != "AXSecureTextField"
  else { return "not-editor-" + role(f) }
  func status() -> String {
    guard NSWorkspace.shared.frontmostApplication?.processIdentifier == app.processIdentifier,
      let w = node(target, kAXFocusedWindowAttribute), CFEqual(win, w),
      let field = node(target, kAXFocusedUIElementAttribute), CFEqual(field, f),
      let owner = node(field, kAXWindowAttribute), CFEqual(owner, win),
      let caret = attr(field, kAXSelectedTextRangeAttribute),
      CFGetTypeID(caret) == AXValueGetTypeID()
    else { return "focus-or-metadata-unavailable" }
    var range = CFRange()
    let selection = caret as! AXValue
    guard AXValueGetType(selection) == .cfRange, AXValueGetValue(selection, .cfRange, &range)
    else { return "missing-metadata" }
    if checkHome {
      return homeStatus(field: field, window: win, pid: app.processIdentifier, selection: range)
    }
    return CodexMarker.check(
      count: attr(field, kAXNumberOfCharactersAttribute) as? Int, selection: range
    ) { attr(field, kAXValueAttribute) as? String }
  }
  let state = status()
  if checkHome { return state == status() ? state : "focus-changed" }
  guard state == "matched" else { return state }
  func stillHere() -> Bool { status() == "matched" }
  guard stillHere() else { return "focus-changed" }
  var lines = ["marker-match " + role(f) + " " + labelClass(f)]
  var current = f
  for depth in 1...6 {
    guard stillHere(), let p = node(current, kAXParentAttribute),
      role(p) == "AXGroup" || role(p) == "AXToolbar"
    else { break }
    let peers = children(p)
    if peers.count > 18 { break }
    lines.append("level \(depth) " + peers.map(role).joined(separator: ","))
    var pending = peers.filter { !CFEqual($0, current) }
    var visited = 0
    for _ in 0..<4 {
      guard pending.count + visited <= 38, stillHere() else { break }
      visited += pending.count
      for item in pending
      where [
        "AXPopUpButton", "AXRadioButton", "AXButton", "AXMenuButton", "AXCheckBox", "AXComboBox",
      ].contains(role(item)) {
        let tag = labelClass(item)
        if !tag.isEmpty { lines.append(role(item) + " " + tag) }
      }
      pending = pending.filter { role($0) == "AXGroup" || role($0) == "AXToolbar" }.flatMap(
        children)
    }
    current = p
    if depth >= 5 && lines.contains(where: { $0.contains("agy-pilot") }) { break }
  }
  guard stillHere() else { return "focus-changed" }
  return lines.joined(separator: "\n")
}
#if !CODEX_GATE_TEST
@main private enum CodexProbe {
  static func main() {
    let flags = Array(CommandLine.arguments.dropFirst())
    if flags == ["--check-empty-home"] { print(inspect(checkHome: true)); return }
    if flags == ["--check-test-marker"] { print(inspect()); return }
    guard flags == ["--wait-test-marker"] else { print("inactive"); return }
    let deadline = ProcessInfo.processInfo.systemUptime + 180
    var last = ""
    while ProcessInfo.processInfo.systemUptime < deadline {
      let state = autoreleasepool { inspect() }
      if state != last { print(state); fflush(stdout); last = state }
      if state.hasPrefix("marker-match ") || state == "not-trusted" { return }
      RunLoop.current.run(until: Date().addingTimeInterval(2.5))
    }
    print("timed-out")
  }
}
#endif
