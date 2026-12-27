import Foundation

@main enum CodexMarkerTest {
  static func main() {
    let marker = "PILOT-AX-5719"
    let n = marker.utf16.count
    let end = CFRange(location: n, length: 0)
    var reads = 0
    func check(_ count: Int?, _ selection: CFRange?, _ value: String? = nil) -> String {
      CodexMarker.check(count: count, selection: selection) {
        reads += 1
        return value
      }
    }
    precondition(check(nil, end) == "missing-metadata")
    precondition(check(n, nil) == "missing-metadata")
    precondition(check(1, CFRange(location: 0, length: 0)) == "at-start-short")
    precondition(check(0, CFRange(location: 0, length: 0)) == "at-start-short")
    precondition(check(n - 1, end) == "wrong-length")
    precondition(check(n + 2, end) == "wrong-length")
    precondition(check(n, CFRange(location: n - 1, length: 0)) == "wrong-caret")
    precondition(check(n + 1, CFRange(location: n + 1, length: 0)) == "wrong-caret")
    precondition(check(n, CFRange(location: n - 1, length: 1)) == "selection-active")
    precondition(reads == 0)
    precondition(check(n, end, marker) == "matched")
    precondition(check(n + 1, end, marker + "\n") == "matched")
    precondition(check(n, end, marker + "\n") == "no-marker")
    precondition(check(n + 1, end, marker) == "no-marker")
    precondition(check(n, end, "PILOT-AX-5718") == "no-marker")
    precondition(check(n + 1, end, marker + " ") == "no-marker")
    precondition(check(n + 1, end, marker + "\u{200b}") == "no-marker")
    precondition(check(n, end) == "no-marker")
    precondition(reads == 8)
    print("PASS: 17 marker cases, 9 rejected before reading AXValue")
    let text = ["ProseMirror"]
    let common = ["ComposerLayoutBody-uBBf1A", "ComposerSurface-kBJVbE"]
    let home = common + ["HomeDefaultSurface-TqUksh"]
    precondition(CodexHome.isHome(editor: text, bar: home))
    precondition(!CodexHome.isHome(editor: text, bar: common))
    precondition(!CodexHome.isHome(editor: text, bar: common + ["not-HomeDefaultSurface-TqUksh"]))
    precondition(!CodexHome.isHome(editor: [], bar: home))
    precondition(CodexHome.projectLabel(["切换项目", "agy-pilot"]))
    precondition(CodexHome.projectLabel(["/Users/liudb/WorkSpace/agy-pilot"]))
    precondition(!CodexHome.projectLabel(["agy-pilot-test", "切换项目"]))
    precondition(!CodexHome.projectLabel(["/other/agy-pilot"]))
    precondition(!CodexHome.projectLabel([]))
    let start = CFRange(location: 0, length: 0)
    precondition(CodexHome.empty(count: 0, selection: start) { "" })
    precondition(CodexHome.empty(count: 1, selection: start) { "\n" })
    precondition(!CodexHome.empty(count: 1, selection: start) { "x" })
    precondition(!CodexHome.empty(count: 0, selection: start) { "\n" })
    precondition(!CodexHome.empty(count: nil, selection: start) { fatalError() })
    precondition(!CodexHome.empty(count: 10, selection: start) { fatalError() })
    precondition(!CodexHome.empty(count: 1, selection: end) { fatalError() })
    precondition(!CodexHome.empty(count: 1, selection: CFRange(location: 0, length: 1)) { fatalError() })
    let window = CGRect(x: 0, y: 10, width: 800, height: 600)
    let owned = CodexHome.Layer(frame: window, sameProcess: true)
    let full = CodexHome.Layer(frame: window, sameProcess: false)
    let button = CGRect(x: 30, y: 90, width: 90, height: 30)
    let part = CodexHome.Layer(frame: button, sameProcess: true)
    let away = CodexHome.Layer(frame: CGRect(x: 0, y: 0, width: 40, height: 20), sameProcess: false)
    func visibility(_ layers: [CodexHome.Layer], _ rects: [CGRect] = []) -> String {
      CodexHome.visibility(window: window, controls: rects.isEmpty ? [button] : rects, layers: layers)
    }
    precondition(visibility([owned, full]) == "visible")
    precondition(visibility([away, owned]) == "visible")
    precondition(visibility([full, owned]) == "obscured")
    precondition(visibility([part, owned]) == "obscured")
    precondition(visibility([full]) == "window-unknown")
    precondition(visibility([owned, owned]) == "window-unknown")
    precondition(visibility([owned], [button, .zero]) == "bounds-unknown")
    precondition(visibility([owned], [away.frame]) == "bounds-unknown")
    print("PASS: 25 checks for home, project, empty draft and window visibility")
    // Dock owns a display-sized layer. Its usable desktop can include the controls.
    let display = CGRect(x: -2560, y: -333, width: 2560, height: 1440)
    let workArea = CGRect(x: -2560, y: -305, width: 2560, height: 1310)
    let external = CodexHome.Layer(frame: display, sameProcess: false, dockInterior: workArea)
    let host = CodexHome.Layer(frame: display, sameProcess: true)
    let target = CGRect(x: -1700, y: 400, width: 130, height: 28)
    let touchingDock = CGRect(x: -1280, y: 1000, width: 130, height: 28)
    let occlusion = CodexHome.Layer(frame: target, sameProcess: false)
    func onExternal(_ layers: [CodexHome.Layer], _ controls: [CGRect]) -> String {
      CodexHome.visibility(window: display, controls: controls, layers: layers)
    }
    precondition(onExternal([external, host], [target]) == "visible")
    precondition(onExternal([external, host], [target, touchingDock]) == "obscured")
    precondition(onExternal([external, occlusion, host], [target]) == "obscured")
    precondition(onExternal([.init(frame: display, sameProcess: false), host], [target]) == "obscured")
    print("PASS: 4 external-display and Dock checks")
  }
}
