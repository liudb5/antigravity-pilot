import AppKit
import Darwin

enum Host: String, Sendable {
    case codex
    case antigravity
}

struct Recommendation: Decodable, Sendable {
    let mode: String
    let model: String
    let effort: String
    let reason: String
    let action: String
    let alternative: String
    let warning: String
    let source: String
    let candidate: Bool?
}

enum Outcome: Sendable {
    case recommendation(Recommendation)
    case timedOut
    case failed
}

enum AdvisorProcess {
    static let inputLimit = 32 * 1024
    private static let outputLimit = 64 * 1024

    static func run(task: String, host: Host, script: URL) -> Outcome {
        guard !Task.isCancelled else { return .failed }
        let input = Data(task.utf8)
        guard !input.isEmpty, input.count <= inputLimit else { return .failed }

        let process = Process()
        let inputPipe = Pipe()
        let outputPipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-I", "-B", script.path, "--host", host.rawValue, "--json"]
        let signal = Intent.signal(task, directory: script.deletingLastPathComponent())
        process.arguments?.append(contentsOf: ["--intent", signal])
        #if NATIVE_AGENT
        process.arguments?.append("--presend")
        #endif
        process.currentDirectoryURL = script.deletingLastPathComponent()
        process.standardInput = inputPipe
        process.standardOutput = outputPipe
        process.standardError = FileHandle.nullDevice

        let writer = inputPipe.fileHandleForWriting
        let reader = outputPipe.fileHandleForReading
        let inputFD = writer.fileDescriptor
        let outputFD = reader.fileDescriptor
        guard fcntl(inputFD, F_SETNOSIGPIPE, 1) != -1,
              fcntl(inputFD, F_SETFL, O_NONBLOCK) != -1,
              fcntl(outputFD, F_SETFL, O_NONBLOCK) != -1 else { return .failed }

        let deadline = DispatchTime.now() + .seconds(3)
        do {
            try process.run()
        } catch {
            return .failed
        }
        var writeOffset = 0
        defer {
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
            }
            if writeOffset < input.count {
                try? writer.close()
            }
            try? reader.close()
        }

        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        var reachedEOF = false

        while true {
            if Task.isCancelled { return .failed }
            if DispatchTime.now() >= deadline { return .timedOut }
            if reachedEOF && !process.isRunning { break }

            let hasInput = writeOffset < input.count
            var descriptors = [
                pollfd(fd: hasInput ? inputFD : -1, events: Int16(POLLOUT), revents: 0),
                pollfd(fd: reachedEOF ? -1 : outputFD, events: Int16(POLLIN), revents: 0),
            ]
            let ready = poll(&descriptors, nfds_t(descriptors.count), 20)
            if ready < 0 {
                if errno == EINTR { continue }
                return .failed
            }
            if ready == 0 { continue }

            if descriptors[0].revents != 0 {
                let count = input.withUnsafeBytes { bytes in
                    write(inputFD, bytes.baseAddress!.advanced(by: writeOffset), input.count - writeOffset)
                }
                if count > 0 {
                    writeOffset += count
                    if writeOffset == input.count {
                        try? writer.close() // EOF marks the end of the submitted task.
                    }
                } else if count == 0 || (errno != EINTR && errno != EAGAIN) {
                    return .failed
                }
            }

            if descriptors[1].revents != 0 {
                let count = read(outputFD, &buffer, buffer.count)
                if count > 0 {
                    guard output.count + count <= outputLimit else { return .failed }
                    output.append(contentsOf: buffer.prefix(count))
                } else if count == 0 {
                    reachedEOF = true
                } else if errno != EINTR && errno != EAGAIN {
                    return .failed
                }
            }
        }

        guard writeOffset == input.count,
              process.terminationReason == .exit,
              process.terminationStatus == 0,
              let result = try? JSONDecoder().decode(Recommendation.self, from: output)
        else { return .failed }
        return .recommendation(result)
    }
}

#if !NATIVE_AGENT
private final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

private final class TaskEditor: NSTextView {
    override func menu(for event: NSEvent) -> NSMenu? {
        Self.editMenu()
    }

    static func editMenu() -> NSMenu {
        let menu = NSMenu(title: "编辑")
        menu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        menu.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        menu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        menu.addItem(withTitle: "全选", action: #selector(NSResponder.selectAll(_:)), keyEquivalent: "a")
        return menu
    }
}

@MainActor
private final class AdvisorWindowController: NSWindowController, NSTextViewDelegate, NSWindowDelegate {
    private let hostControl = NSSegmentedControl(labels: ["Codex", "Antigravity"], trackingMode: .selectOne, target: nil, action: nil)
    private let taskEditor = TaskEditor(frame: NSRect(x: 0, y: 0, width: 624, height: 128))
    private let submitButton = NSButton(title: "获取建议", target: nil, action: nil)
    private let clearButton = NSButton(title: "清空", target: nil, action: nil)
    private let results = NSScrollView()
    private let spinner = NSProgressIndicator()
    private var currentRequest: UUID?
    private var workers: [UUID: Task<Outcome, Never>] = [:]

    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 680, height: 680),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        super.init(window: window)
        window.title = "模式选型建议"
        window.contentMinSize = NSSize(width: 520, height: 535)
        window.isRestorable = false
        window.delegate = self
        window.initialFirstResponder = taskEditor
        window.center()
        createContent(in: window)
        reset()
    }

    required init?(coder: NSCoder) { nil }

    private func createContent(in window: NSWindow) {
        let content = NSView()
        let body = verticalStack(spacing: 12)
        window.contentView = content
        content.addSubview(body)
        NSLayoutConstraint.activate([
            body.topAnchor.constraint(equalTo: content.topAnchor, constant: 24),
            body.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 27),
            body.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -27),
            body.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -22),
        ])

        let heading = label("为任务选择工作模式", font: .systemFont(ofSize: 26, weight: .semibold))
        addFullWidth(heading, to: body)
        addFullWidth(label("建议基于本地候选目录。当前工具里的实际选择未知。", color: .secondaryLabelColor), to: body)

        hostControl.selectedSegment = 0
        hostControl.target = self
        hostControl.action = #selector(hostChanged)
        hostControl.setAccessibilityLabel("目标工具")
        let hostRow = horizontalStack([label("目标工具", font: .systemFont(ofSize: 13, weight: .medium)), hostControl], spacing: 14)
        body.addArrangedSubview(hostRow)
        body.setCustomSpacing(16, after: hostRow)

        let taskLabel = label("任务描述", font: .systemFont(ofSize: 13, weight: .semibold))
        body.addArrangedSubview(taskLabel)
        body.setCustomSpacing(6, after: taskLabel)
        let editorScroll = configureEditor()
        addFullWidth(editorScroll, to: body)
        let editorHeight = editorScroll.heightAnchor.constraint(equalToConstant: 136)
        editorHeight.priority = .defaultHigh
        NSLayoutConstraint.activate([editorHeight, editorScroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 90)])

        submitButton.target = self
        submitButton.action = #selector(submit)
        submitButton.keyEquivalent = "\r"
        submitButton.keyEquivalentModifierMask = .command
        submitButton.setAccessibilityHelp("快捷键为 Command 加 Return")
        clearButton.target = self
        clearButton.action = #selector(clear)
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        NSLayoutConstraint.activate([
            spinner.widthAnchor.constraint(equalToConstant: 16),
            spinner.heightAnchor.constraint(equalToConstant: 16),
        ])
        let buttons = horizontalStack([submitButton, clearButton, spinner], spacing: 8)
        let privacy = label("最多 32 KiB，关闭时清空。", font: .systemFont(ofSize: 12), color: .secondaryLabelColor)
        let toolbar = NSView()
        for view in [buttons, privacy] {
            view.translatesAutoresizingMaskIntoConstraints = false
            toolbar.addSubview(view)
            view.centerYAnchor.constraint(equalTo: toolbar.centerYAnchor).isActive = true
        }
        NSLayoutConstraint.activate([
            buttons.leadingAnchor.constraint(equalTo: toolbar.leadingAnchor),
            privacy.trailingAnchor.constraint(equalTo: toolbar.trailingAnchor),
            privacy.leadingAnchor.constraint(greaterThanOrEqualTo: buttons.trailingAnchor, constant: 8),
            toolbar.heightAnchor.constraint(equalToConstant: 32),
        ])
        addFullWidth(toolbar, to: body)
        body.setCustomSpacing(14, after: toolbar)

        let resultHeading = label("建议", font: .systemFont(ofSize: 15, weight: .semibold))
        body.addArrangedSubview(resultHeading)
        body.setCustomSpacing(6, after: resultHeading)
        results.borderType = .bezelBorder
        results.hasVerticalScroller = true
        results.autohidesScrollers = true
        results.heightAnchor.constraint(greaterThanOrEqualToConstant: 104).isActive = true
        addFullWidth(results, to: body)
    }

    private func configureEditor() -> NSScrollView {
        taskEditor.delegate = self
        taskEditor.isRichText = false
        taskEditor.importsGraphics = false
        taskEditor.allowsUndo = false
        taskEditor.isContinuousSpellCheckingEnabled = false
        taskEditor.isGrammarCheckingEnabled = false
        taskEditor.isAutomaticSpellingCorrectionEnabled = false
        taskEditor.isAutomaticTextCompletionEnabled = false
        taskEditor.isAutomaticTextReplacementEnabled = false
        taskEditor.isAutomaticDashSubstitutionEnabled = false
        taskEditor.isAutomaticQuoteSubstitutionEnabled = false
        taskEditor.isAutomaticLinkDetectionEnabled = false
        taskEditor.isAutomaticDataDetectionEnabled = false
        taskEditor.smartInsertDeleteEnabled = false
        taskEditor.enabledTextCheckingTypes = 0
        if #available(macOS 14.0, *) {
            taskEditor.inlinePredictionType = .no
        }
        if #available(macOS 15.0, *) {
            taskEditor.writingToolsBehavior = .none
        }
        taskEditor.font = .systemFont(ofSize: 14)
        taskEditor.textContainerInset = NSSize(width: 8, height: 8)
        taskEditor.isVerticallyResizable = true
        taskEditor.isHorizontallyResizable = false
        taskEditor.autoresizingMask = .width
        taskEditor.textContainer?.widthTracksTextView = true
        taskEditor.setAccessibilityLabel("任务描述，可输入或粘贴多行文本")

        let scroll = NSScrollView()
        scroll.borderType = .bezelBorder
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = taskEditor
        return scroll
    }

    func textView(_ textView: NSTextView, shouldChangeTextIn affectedCharRange: NSRange, replacementString: String?) -> Bool {
        let previous = textView.string
        let previousCharacters = previous as NSString
        guard affectedCharRange.location <= previousCharacters.length,
              affectedCharRange.length <= previousCharacters.length - affectedCharRange.location else { return false }
        let removed = previousCharacters.substring(with: affectedCharRange)
        let remainingSize = AdvisorProcess.inputLimit - (previous.utf8.count - removed.utf8.count)
        guard remainingSize >= 0,
              (replacementString ?? "").utf8.prefix(remainingSize + 1).count <= remainingSize else {
            reset(message: "任务描述最多支持 32 KiB。请缩短后重试。", isError: true)
            return false
        }
        return true
    }

    func textDidChange(_ notification: Notification) { reset() }

    @objc private func hostChanged() { reset() }

    @objc private func clear() {
        taskEditor.string = ""
        reset()
        window?.makeFirstResponder(taskEditor)
    }

    func windowWillClose(_ notification: Notification) {
        taskEditor.string = ""
        reset()
    }

    func cancelWorkersForTermination() -> [Task<Outcome, Never>] {
        taskEditor.string = ""
        reset()
        let tasks = Array(workers.values)
        for task in tasks {
            task.cancel()
        }
        return tasks
    }

    @objc private func submit() {
        let taskText = taskEditor.string
        guard currentRequest == nil, !taskText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        guard let script = Bundle.main.url(forResource: "advisor", withExtension: "py") else {
            reset(message: "暂时无法获取建议。", isError: true)
            return
        }

        let host: Host = hostControl.selectedSegment == 1 ? .antigravity : .codex
        let request = UUID()
        currentRequest = request
        submitButton.isEnabled = false
        spinner.startAnimation(nil)
        showMessage("正在获取建议…")

        let work = Task.detached(priority: .userInitiated) {
            AdvisorProcess.run(task: taskText, host: host, script: script)
        }
        workers[request] = work
        Task { [weak self] in
            let outcome = await work.value
            guard let self else { return }
            workers.removeValue(forKey: request)
            guard currentRequest == request else { return }
            currentRequest = nil
            submitButton.isEnabled = true
            spinner.stopAnimation(nil)
            switch outcome {
            case .recommendation(let result):
                show(result)
            case .timedOut:
                showMessage("获取建议超时。请重试。", isError: true)
            case .failed:
                showMessage("暂时无法获取建议。请重试。", isError: true)
            }
        }
    }

    private func reset(message: String = "输入任务并点击“获取建议”，或按 ⌘↩。", isError: Bool = false) {
        if let request = currentRequest {
            workers[request]?.cancel()
        }
        currentRequest = nil
        spinner.stopAnimation(nil)
        let task = taskEditor.string
        submitButton.isEnabled = !task.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        clearButton.isEnabled = !task.isEmpty
        showMessage(message, isError: isError)
    }

    private func showMessage(_ message: String, isError: Bool = false) {
        let stack = verticalStack(spacing: 0)
        addFullWidth(label(message, color: isError ? .systemRed : .secondaryLabelColor), to: stack)
        showResultContent(stack)
    }

    private func show(_ result: Recommendation) {
        let stack = verticalStack(spacing: 13)
        let fields = [("工作模式", result.mode), ("模型", result.model), ("强度", result.effort)]
        let summary = horizontalStack(fields.map { name, value in
            let column = verticalStack(spacing: 4)
            addFullWidth(label(name, font: .systemFont(ofSize: 12), color: .secondaryLabelColor), to: column)
            addFullWidth(label(value, font: .systemFont(ofSize: 16, weight: .semibold)), to: column)
            return column
        }, spacing: 16)
        summary.alignment = .top
        summary.distribution = .fillEqually
        addFullWidth(summary, to: stack)
        for (name, value) in [("原因", result.reason), ("行动", result.action), ("备选", result.alternative), ("警告", result.warning)] where !value.isEmpty {
            let section = verticalStack(spacing: 3)
            addFullWidth(label(name, font: .systemFont(ofSize: 13, weight: .semibold)), to: section)
            addFullWidth(label(value), to: section)
            addFullWidth(section, to: stack)
        }
        if !result.source.isEmpty {
            addFullWidth(label(result.source, font: .systemFont(ofSize: 12), color: .secondaryLabelColor), to: stack)
        }
        showResultContent(stack)
    }

    private func showResultContent(_ stack: NSStackView) {
        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(stack)
        results.documentView = document
        let clip = results.contentView
        NSLayoutConstraint.activate([
            document.leadingAnchor.constraint(equalTo: clip.leadingAnchor),
            document.topAnchor.constraint(equalTo: clip.topAnchor),
            document.widthAnchor.constraint(equalTo: clip.widthAnchor),
            stack.topAnchor.constraint(equalTo: document.topAnchor, constant: 15),
            stack.leadingAnchor.constraint(equalTo: document.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: document.trailingAnchor, constant: -16),
            stack.bottomAnchor.constraint(equalTo: document.bottomAnchor, constant: -15),
        ])
        clip.scroll(to: .zero)
        results.reflectScrolledClipView(clip)
    }

    private func addFullWidth(_ view: NSView, to stack: NSStackView) {
        stack.addArrangedSubview(view)
        view.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    }

    private func verticalStack(spacing: CGFloat) -> NSStackView {
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = spacing
        stack.translatesAutoresizingMaskIntoConstraints = false
        return stack
    }

    private func horizontalStack(_ views: [NSView], spacing: CGFloat) -> NSStackView {
        let stack = NSStackView(views: views)
        stack.orientation = .horizontal
        stack.alignment = .centerY
        stack.spacing = spacing
        return stack
    }

    private func label(
        _ text: String,
        font: NSFont = .systemFont(ofSize: 13),
        color: NSColor = .labelColor
    ) -> NSTextField {
        let field = NSTextField(wrappingLabelWithString: text)
        field.font = font
        field.textColor = color
        field.maximumNumberOfLines = 0
        return field
    }
}

@MainActor
private final class AdvisorApplication: NSObject, NSApplicationDelegate {
    private var controller: AdvisorWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let bar = NSMenu()
        let app = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "退出模式选型建议", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        app.submenu = appMenu
        bar.addItem(app)

        let edit = NSMenuItem(title: "编辑", action: nil, keyEquivalent: "")
        edit.submenu = TaskEditor.editMenu()
        bar.addItem(edit)
        NSApp.mainMenu = bar

        let window = AdvisorWindowController()
        controller = window
        window.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let tasks = controller?.cancelWorkersForTermination(), !tasks.isEmpty else { return .terminateNow }
        Task {
            for task in tasks {
                _ = await task.value
            }
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

@main
private enum Main {
    @MainActor static func main() {
        let app = NSApplication.shared
        let delegate = AdvisorApplication()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
#endif
