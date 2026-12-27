import Foundation

@main enum NativeGateTest {
    static func main() {
        let first = Data("任务 1".utf8), last = Data("任务 2".utf8), empty = Data()
        var gate = DraftGate()
        precondition(gate.observe(first, selected: "A", now: 0) == .idle)
        precondition(gate.observe(empty, selected: "A", now: 1) == .ready)
        precondition(gate.observe(first, selected: "A", now: 2) == .wait)
        precondition(gate.observe(last, selected: "A", now: 3.7) == .wait)
        precondition(gate.observe(last, selected: "A", now: 4.6) == .wait)
        precondition(gate.observe(last, selected: "A", now: 5.6) == .inspect)
        precondition(gate.observe(last, selected: "A", now: 8) == .manual)
        precondition(gate.observe(first, selected: "A", now: 9) == .manual)
        precondition(gate.observe(empty, selected: "A", now: 10) == .ready)
        precondition(gate.observe(empty, selected: "B", now: 11) == .manual)
        precondition(gate.observe(first, selected: "A", now: 12) == .manual)
        precondition(gate.observe(empty, selected: "B", now: 13) == .ready)
        precondition(gate.observe(first, selected: "B", now: 14) == .wait)
        precondition(gate.observe(first, selected: "C", now: 16) == .manual)
        precondition(gate.observe(first, selected: "B", now: 18) == .manual)
        gate = DraftGate()
        precondition(gate.observe(first, selected: "C", now: 19) == .idle)
        // Antigravity can expose the new AXValue before its Send button appears.
        precondition(gate.observe(first, selected: "C", now: 20, sendReady: false) == .idle)
        precondition(gate.observe(empty, selected: "C", now: 21) == .ready)
        precondition(gate.observe(first, selected: "C", now: 22, sendReady: false) == .wait)
        precondition(gate.observe(first, selected: "C", now: 22.5) == .wait)
        precondition(gate.observe(first, selected: "C", now: 24) == .wait)
        precondition(gate.observe(first, selected: "C", now: 24.5) == .inspect)
        precondition(gate.observe(first, selected: "C", now: 25, sendReady: false) == .manual)
        precondition(gate.observe(empty, selected: "C", now: 26) == .ready)
        precondition(gate.observe(first, selected: "C", now: 27, sendReady: false) == .wait)
        precondition(gate.observe(first, selected: "C", now: 28.3) == .manual)
        precondition(gate.observe(empty, selected: "C", now: 29) == .ready)
        precondition(gate.observe(first, selected: "D", now: 30, sendReady: false) == .manual)
        precondition(gate.observe(first, selected: "C", now: 31) == .manual)
        // A stale empty AXValue with an already visible Send is not a fresh blank.
        gate = DraftGate()
        precondition(gate.observe(empty, selected: "A", now: 32, sendReady: false) == .idle)
        precondition(gate.observe(first, selected: "A", now: 33) == .idle)
        precondition(gate.observe(empty, selected: "A", now: 34) == .ready)
        precondition(gate.observe(empty, selected: "A", now: 35, sendReady: false) == .wait)
        precondition(gate.observe(first, selected: "A", now: 35.5) == .wait)
        precondition(gate.observe(first, selected: "A", now: 37.5) == .inspect)
        precondition(gate.observe(empty, selected: "A", now: 38, sendReady: false) == .manual)
        precondition(gate.observe(first, selected: "A", now: 39) == .manual)
        let script = URL(fileURLWithPath: CommandLine.arguments[1])
        for (task, desired) in [
            ("Explain what is a SQL index in plain English.", true),
            ("请解释一个哈希表是什么", true),
            ("好了，接着刚刚的继续", false),
            ("访问返回 403，当前没有权限", false),
            ("只读，给出跨仓接口迁移方案", false),
            ("指定 Neon，帮我解释函数", false)
        ] {
            guard case let .recommendation(rec) = AdvisorProcess.run(task: task, host: .antigravity, script: script),
                  rec.candidate == desired else { fatalError("unexpected native decision") }
        }
        print("PASS: 37 gate transitions, 6 engine round trips")
    }
}
