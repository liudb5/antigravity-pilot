import Foundation
import NaturalLanguage

// Local OS assets only. No asset requests, task history, or network fallback.
enum Intent {
    struct Vector: Encodable {
        let language: String
        let values: [Double]
    }
    private struct Model: Decodable {
        let mean: [Double]
        let weights: [String: [Double]]
    }
    private static let families: Set<String> = [
        "repeat", "light", "standard", "multi", "visual", "clarify", "design", "diagnose", "continue", "blocked"
    ]
    static func vector(_ text: String) -> Vector? {
        guard #available(macOS 14.0, *), !text.isEmpty, text.count <= 1024 else { return nil }
        let chinese = text.unicodeScalars.lazy.filter { (0x3400...0x9fff).contains($0.value) }.prefix(2).count == 2
        let language: NLLanguage = chinese ? .simplifiedChinese : .english
        let identifier = chinese ? "12784592-5D67-4F4C-83D6-A346519146AE" : "5C45D94E-BAB4-4927-94B6-8B5745C46289"
        guard let model = NLContextualEmbedding(language: language),
              model.modelIdentifier == identifier, model.revision == 1,
              model.dimension == 512, model.hasAvailableAssets,
              let output = try? model.embeddingResult(for: text, language: language),
              output.sequenceLength < model.maximumSequenceLength else { return nil }
        var sums = [Double](repeating: 0, count: model.dimension)
        output.enumerateTokenVectors(in: output.string.startIndex..<output.string.endIndex) { values, _ in
            for i in sums.indices { sums[i] += values[i] }
            return true
        }
        guard let unit = normalized(sums) else { return nil }
        return Vector(language: chinese ? "cn" : "en", values: unit)
    }
    private static func normalized(_ values: [Double]) -> [Double]? {
        let norm = sqrt(values.reduce(0) { $0 + $1 * $1 })
        guard norm.isFinite, norm > 0 else { return nil }
        return values.map { $0 / norm }
    }

    // Send only a closed category and a separation band to the existing local engine.
    // The gap is a ranking margin, not a probability.
    static func signal(_ text: String, directory: URL) -> String {
        guard let v = vector(text),
              let data = try? Data(contentsOf: directory.appendingPathComponent("intent.json")),
              data.count <= 512 * 1024,
              let models = try? JSONDecoder().decode([String: Model].self, from: data),
              let model = models[v.language], model.mean.count == v.values.count,
              Set(model.weights.keys) == families,
              let x = normalized(zip(v.values, model.mean).map(-)) else { return "unavailable" }
        var scores: [(String, Double)] = []
        for (label, w) in model.weights {
            guard w.count == x.count else { return "unavailable" }
            let score = zip(x, w).reduce(0.0) { $0 + $1.0 * $1.1 }
            guard score.isFinite else { return "unavailable" }
            scores.append((label, score))
        }
        scores.sort { $0.1 > $1.1 }
        let gap = scores[0].1 - scores[1].1
        guard gap >= 0.035, scores[0].1 >= 0.20 else { return "uncertain" }
        let strong = gap >= 0.12 && scores[0].1 >= 0.32
        return (strong ? "strong:" : "weak:") + scores[0].0
    }
}

#if TRAIN_INTENT
@main private enum ExportVectors {
    static func main() throws {
        let texts = try JSONDecoder().decode([String].self, from: FileHandle.standardInput.readDataToEndOfFile())
        let vectors = texts.compactMap(Intent.vector)
        guard vectors.count == texts.count else { exit(2) }
        FileHandle.standardOutput.write(try JSONEncoder().encode(vectors))
    }
}
#endif
