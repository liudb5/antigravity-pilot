import Foundation

// Batch evaluation only. Input is a JSON array of synthetic texts, never a live editor.
@main enum TestSignals {
    static func main() throws {
        guard CommandLine.arguments.count == 2 else { exit(2) }
        let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let texts = try JSONDecoder().decode([String].self, from: FileHandle.standardInput.readDataToEndOfFile())
        let signals = texts.map { Intent.signal($0, directory: directory) }
        FileHandle.standardOutput.write(try JSONEncoder().encode(signals))
    }
}
