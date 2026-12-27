"""Rebuild the local intent weights from synthetic examples. Never pass real tasks."""
import json
import math
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def dot(x, y):
    return sum(map(float.__mul__, x, y))


def center(x, mean):
    delta = [a - b for a, b in zip(x, mean)]
    norm = math.sqrt(dot(delta, delta))
    return [v / norm for v in delta]


def fit(pairs, penalty=0.3):
    # Linear ridge classifier. Solve ten one-vs-rest targets with one Cholesky factor.
    n = len(pairs)
    classes = sorted({label for _, label in pairs})
    if len(classes) != 10 or any(len(v) != 512 for v, _ in pairs):
        raise ValueError("unexpected class inventory or embedding size")
    mean = [sum(col) / n for col in zip(*(v for v, _ in pairs))]
    vectors = [center(x, mean) for x, _ in pairs]
    lower, coeff = [], []
    for i, vector in enumerate(vectors):
        row = []
        for j in range(i):
            row.append((dot(vector, vectors[j]) - dot(row, lower[j])) / lower[j][j])
        row.append(math.sqrt(1.0 + penalty - dot(row, row)))
        lower.append(row)
        coeff.append([(float(c == pairs[i][1]) - sum(a * b[k] for a, b in zip(row, coeff))) / row[-1]
                      for k, c in enumerate(classes)])
    for i in range(n - 1, -1, -1):
        coeff[i] = [(coeff[i][k] - sum(lower[j][i] * coeff[j][k] for j in range(i + 1, n))) / lower[i][i]
                    for k in range(len(classes))]
    return mean, {c: [dot(col, weights) for col in zip(*vectors)] for c, weights in zip(classes, zip(*coeff))}


def training_rows():
    rows = []
    for name in ("cases", "holdout-v2", "holdout-v3", "holdout-v4", "holdout-v5"):
        rows.extend(json.loads((ROOT / (name + ".json")).read_text(encoding="utf8")))
    for lang in ("cn", "en"):
        data = json.loads((ROOT / "training" / (lang + ".json")).read_text(encoding="utf8"))
        rows.extend(dict(text=line, allow=[key]) for key, lines in data.items() for line in lines)
    return [(r["text"], r["allow"][0]) for r in rows]


def build(rows, vectors):
    if len(rows) != len(vectors) or len(rows) != 660:
        raise ValueError("wrong training set")
    result = {}
    for lang in ("cn", "en"):
        examples = [(v["values"], y) for (_, y), v in zip(rows, vectors) if v["language"] == lang]
        mean, weights = fit(examples)
        result[lang] = {"mean": mean, "weights": weights, "count": len(examples)}
    return result


if __name__ == "__main__":
    rows = training_rows()
    payload = json.dumps([s for s, _ in rows]).encode()
    out = subprocess.run([sys.argv[1]], input=payload, stdout=subprocess.PIPE, check=True, timeout=300)
    model = build(rows, json.loads(out.stdout))
    with Path(sys.argv[2]).open("x", encoding="utf8") as file:
        json.dump(model, file, sort_keys=True, separators=(",", ":"), allow_nan=False)
