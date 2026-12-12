"""Score recorded blind judgments. This script makes no model calls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHOICES = ("READY", "BLOCKED", "INCOMPLETE")


def score(data, prompts):
    ids = {item["id"] for item in prompts}
    positive = {item["id"] for item in prompts if item["activate"]}
    predicted = set(data["activate"])
    targets = data["targets"]
    if (len(ids) != len(prompts) or len(predicted) != len(data["activate"]) or predicted - ids
            or not targets or set(targets.values()) - set(CHOICES)):
        raise ValueError("Invalid prompt labels or verdicts")
    result = {
        "selection": {"positive": len(positive), "negative": len(ids - positive),
                      "missed": sorted(positive - predicted), "unexpected": sorted(predicted - positive)},
        "reviews": len(targets), "nonReady": sum(t != "READY" for t in targets.values()),
    }
    for arm in ("off", "on"):
        observations = data[arm]
        if observations.keys() != targets.keys() or set(observations.values()) - set(CHOICES):
            raise ValueError("Expected a verdict for every case in both arms")
        different = sorted(i for i, v in observations.items() if v != targets[i])
        result[arm] = {"matches": len(targets) - len(different), "different": different,
                       "falseReady": [i for i in different if observations[i] == "READY"]}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", nargs="?", type=Path, default=HERE / "observations.json")
    args = parser.parse_args()
    observations = json.loads(args.observations.read_text(encoding="utf-8"))
    requests = json.loads((HERE / "triggers.json").read_text(encoding="utf-8"))
    print(json.dumps(score(observations, requests), indent=2))
