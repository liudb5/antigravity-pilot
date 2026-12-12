"""Reconcile sanitized, chronological evidence. No repository or shell access."""
from __future__ import annotations

import json
import re
import sys

LIMIT = 1_048_576
EXIT = {"READY": 0, "BLOCKED": 1, "INCOMPLETE": 3}
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
SECRET = re.compile(r"(?:sk-|gh[pousr]_|github_pat_|AKIA|eyJ)[a-z0-9_.-]{10,}", re.I)


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value) or SECRET.search(value):
        raise ValueError("Expected a short, non-sensitive identifier")
    return value


def labels(items):
    if not isinstance(items, list) or len(items) > 512:
        raise ValueError("Expected at most 512 labels")
    if len(set(map(label, items))) != len(items):
        raise ValueError("Duplicate label")
    return items


def fields(obj, required, optional=()):
    if (not isinstance(obj, dict) or set(required) - obj.keys()
            or obj.keys() - set(required) - set(optional)):
        raise ValueError("Missing or unexpected fields")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate key")
    return obj


def validate_run(run):
    counts = ("expected", "executed", "unexpected_skips")
    fields(run, ("check", "revision", "exit", "complete"), counts)
    label(run["check"])
    if run["revision"] is not None:
        label(run["revision"])
    if run["exit"] is not None and type(run["exit"]) is not int:
        raise ValueError("Invalid exit")
    if type(run["complete"]) is not bool:
        raise ValueError("Invalid completeness")
    for field in counts:
        if field in run and (type(run[field]) is not int or run[field] < 0):
            raise ValueError("Invalid count")
    if "expected" in run and "executed" not in run:
        raise ValueError("Expected count needs an executed count")


def classify(run):
    code = run["exit"]
    if code is None:
        return "unknown", "unconfirmed_exit"
    if code != 0:
        return "failed", "nonzero_exit"
    if run.get("unexpected_skips", 0):
        return "unknown", "unexpected_skips"
    if run.get("executed") == 0:
        return "unknown", "zero_tests"
    if "expected" in run and run["executed"] < run["expected"]:
        return "unknown", "short_run"
    if not run["complete"]:
        return "unknown", "incomplete_run"
    return "passed", "complete"


def summarize(name, required, revision, history):
    """Results for other revisions cannot overwrite evidence for this revision."""
    row = {"check": name, "required": required, "blocking": True,
           "status": "untested", "reason": "missing", "exit": None, "revision": None}
    if not history:
        return row
    failure = None
    current = None
    unbound = False
    past = None
    for run in history:
        rev = run["revision"]
        if rev is None:
            unbound = True
            continue
        status, reason = classify(run)
        if rev != revision:
            if current is not None:
                continue
            # An incomplete rerun cannot erase the failure it was meant to check.
            if not (past and past[0] == "failed" and status == "unknown"):
                past = (status, rev, run["exit"])
            continue
        current = (status, reason, run["exit"])
        if status == "failed":
            failure = run["exit"]
        elif status == "passed":
            past = None
            failure = None
            unbound = False

    if failure is not None:
        row.update(status="failed", reason="nonzero_exit", revision=revision, exit=failure)
    elif unbound:
        row.update(status="unknown", reason="unverified_revision")
    elif current and not (current[0] == "unknown" and past and past[0] == "failed"):
        status, reason, code = current
        row.update(status=status, reason=reason, revision=revision, exit=code, blocking=status != "passed")
    else:
        previous, old_revision, old_code = past
        row.update(status="stale", reason="older_revision", revision=old_revision,
                   exit=old_code, blocking=required or previous != "passed")
    if row["blocking"] and row["status"] in ("stale", "unknown") and past and past[0] == "failed":
        row["prior_failure"] = True
    return row


def evaluate(data):
    fields(data, ("revision", "required", "runs"), ("review", "blockers"))
    revision = label(data["revision"])
    required = labels(data["required"])
    review = labels(data.get("review", []))
    blockers = labels(data.get("blockers", []))
    if not isinstance(data["runs"], list) or len(data["runs"]) > 4096:
        raise ValueError("Invalid runs array")
    checks = {name: [] for name in required}
    for run in data["runs"]:
        validate_run(run)
        checks.setdefault(run["check"], []).append(run)
    result = {"revision": revision, "Passed": [], "Failed": [], "Untested": [],
              "review": review, "blockers": blockers, "requirements_known": bool(required)}
    for name, history in checks.items():
        row = summarize(name, name in required, revision, history)
        group = {"passed": "Passed", "failed": "Failed"}.get(row["status"], "Untested")
        result[group].append(row)
    if result["Failed"] or blockers:
        result["outcome"] = "BLOCKED"
    elif not required or review or any(r["blocking"] for r in result["Untested"]):
        result["outcome"] = "INCOMPLETE"
    else:
        result["outcome"] = "READY"
    return result


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("Oversize input")
        result = evaluate(json.loads(raw.decode("utf-8"), object_pairs_hook=unique))
    except (ValueError, TypeError, RecursionError, OverflowError):
        # Never include supplied values, snippets or untrusted field names in errors.
        print('{"error":"invalid_evidence","outcome":"INCOMPLETE"}')
        return 2
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return EXIT[result["outcome"]]


if __name__ == "__main__":
    sys.exit(main())
