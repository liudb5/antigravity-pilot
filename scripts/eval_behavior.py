#!/usr/bin/env python3
"""Replay offline routing fixtures. Optionally score manually collected paired agent runs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hooks.config import DEFAULT_CONFIG
from hooks.routing import estimate_turn_mode, parse_turn_directives


def ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def score_runs(observations: list, cases: list) -> dict:
    """A row is one matched pair. Missing metrics remain unknown, never zero."""
    if not isinstance(observations, list):
        raise ValueError("Expected an array of observations")
    lookup = {case["id"]: case for case in cases}
    totals = {"positive": 0, "negative": 0, "hits": 0, "false": 0}
    deltas = {"success": [], "tokens": [], "retries": []}
    for item in observations:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or item["id"] not in lookup:
            raise ValueError("Unknown observation ID")
        if any(not isinstance(item.get(mode, {}), dict) for mode in ("on", "off")):
            raise ValueError("Expected measurement objects for on/off")
        case = lookup[item["id"]]
        skills = item.get("skills")
        if not isinstance(skills, list) or not all(isinstance(s, str) for s in skills):
            raise ValueError("Expected an array of observed skill names")
        target = case["targetSkill"]
        triggered = target in skills if target else bool(skills)
        if case["expectedTrigger"]:
            totals["positive"] += 1
            totals["hits"] += int(triggered)
        else:
            totals["negative"] += 1
            totals["false"] += int(triggered)
        for key in deltas:
            on, off = (item.get(mode, {}).get(key) for mode in ("on", "off"))
            expected = bool if key == "success" else int
            for value in (on, off):
                if value is not None and (type(value) is not expected or value < 0):
                    raise ValueError(f"Invalid measurement: {key}")
            if on is not None and off is not None:
                deltas[key].append(int(on) - int(off))
    return {"observations": len(observations), "caseCoverage": len({r["id"] for r in observations}),
            "triggerRecall": ratio(totals["hits"], totals["positive"]),
            "falsePositiveRate": ratio(totals["false"], totals["negative"]),
            "meanOnMinusOff": {key: {"pairs": len(values), "delta": ratio(sum(values), len(values))}
                               for key, values in deltas.items()}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, help="Optional JSON array of paired results")
    args = parser.parse_args()
    cases = json.loads((ROOT / "evals/routing_cases.json").read_text(encoding="utf-8"))
    failures = []
    for prompt, expected in cases:
        actual = estimate_turn_mode(prompt, DEFAULT_CONFIG, parse_turn_directives(prompt), {})
        if actual != expected:
            failures.append({"prompt": prompt, "actual": actual, "expected": expected})
    result = {"routingCases": len(cases), "routingFailures": failures,
              "rulesCharacters": len((ROOT / "rules/AGENTS.md").read_text(encoding="utf-8")),
              "observedModelRuns": None}
    if args.observations:
        dataset = json.loads((ROOT / "evals/skill_eval_cases.json").read_text(encoding="utf-8"))
        observations = json.loads(args.observations.read_text(encoding="utf-8"))
        result["observedModelRuns"] = score_runs(observations, dataset["cases"])
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
