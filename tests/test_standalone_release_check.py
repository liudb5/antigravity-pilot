"""Exercise the portable evidence helpers with explicit outcomes and plugin parity."""
from __future__ import annotations

import copy
import importlib.util
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import assertion_audit, verification
from core.redaction import command_label
from hooks.state import DEFAULT_SESSION

SKILL = ROOT / "standalone" / "pilot-release-check"
CASES = ROOT / "evals" / SKILL.name


def helper(name):
    spec = importlib.util.spec_from_file_location("portable_" + name, SKILL / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


checks = helper("checks")
audit = helper("assertion_audit")


def cases(filename):
    return json.loads((CASES / (filename + ".json")).read_text(encoding="utf-8"))


def invoke(name, data):
    with tempfile.TemporaryDirectory() as work:
        script = Path(work) / "isolated.py"
        script.write_bytes((SKILL / "scripts" / (name + ".py")).read_bytes())
        result = subprocess.run([sys.executable, "-I", "-B", "-S", str(script)],
                                input=data if isinstance(data, bytes) else json.dumps(data).encode(),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=work, timeout=15)
        if result.stderr or list(Path(work).iterdir()) != [script]:
            raise AssertionError("Helper emitted diagnostics or wrote extra files")
        return result.returncode, json.loads(result.stdout)


def rows(report):
    return {r["check"]: r for group in ("Passed", "Failed", "Untested") for r in report[group]}


def compare_plugin(test, data, result):
    # Compare only shared, unambiguous observations. The plugin has no required
    # list sentinel, assertion review field or portable notion of unbound runs.
    if not data["required"] or data.get("review") or data.get("blockers"):
        return
    if any(run["revision"] is None or not run["complete"] or "executed" in run for run in data["runs"]):
        return
    session = copy.deepcopy(DEFAULT_SESSION)
    config = {"requiredChecks": data["required"]}
    verification.sync_requirements(session, config)
    for rev in ("r1", "r2"):
        if rev == "r2":
            verification.edited(session, config)
        for run in data["runs"]:
            if run["revision"] != rev:
                continue
            code = run["exit"]
            status = "unknown" if code is None else "passed" if code == 0 else "failed"
            verification.record(session, run["check"], status, code, session["revision"],
                                config, [run["check"]])
    expected = {False: "BLOCKED", True: "READY", None: "INCOMPLETE"}[verification.verdict(session)]
    test.assertEqual(result["outcome"], expected)
    observed = {command_label(key): (x["status"], x["required"], x["blocking"], x["exit"])
                for key, x in rows(result).items()}
    reference = {x["name"]: (x["status"], x["required"], x["blocking"], x["exitCode"])
                 for x in verification.snapshot(session)}
    test.assertEqual(observed, reference)


class Evidence(unittest.TestCase):
    def test_reconcile_four_runs_around_an_edit(self):
        # 6^4 run sequences, 5 positions for the edit, one optional check.
        options = list(itertools.product(("unit", "lint"), (0, 1, None)))
        for cut in range(5):
            for sequence in itertools.product(options, repeat=4):
                runs = [{"revision": "r1" if i < cut else "r2", "check": name, "exit": code, "complete": True}
                        for i, (name, code) in enumerate(sequence)]
                evidence = {"revision": "r2", "required": ["unit"], "runs": runs}
                with self.subTest(cut=cut, sequence=sequence):
                    compare_plugin(self, evidence, checks.evaluate(evidence))

    def test_prior_optional_failure_remains_visible(self):
        report = checks.evaluate({"required": ["lint"], "revision": "r2", "runs": [
            {"check": "e2e", "revision": "r1", "exit": 1, "complete": True},
            {"check": "lint", "revision": "r2", "exit": 0, "complete": True}]})
        self.assertTrue(rows(report)["e2e"]["prior_failure"])
        self.assertTrue(rows(report)["e2e"]["blocking"])

    def test_prior_optional_unknown_not_blocking_while_failed_then_incomplete_still_blocks(self):
        ok_report = checks.evaluate({"required": ["lint"], "revision": "r2", "runs": [
            {"check": "e2e", "revision": "r1", "exit": None, "complete": True},
            {"check": "lint", "revision": "r2", "exit": 0, "complete": True}]})
        self.assertEqual(ok_report["outcome"], "READY")
        self.assertEqual(rows(ok_report)["e2e"]["status"], "stale")
        self.assertFalse(rows(ok_report)["e2e"]["blocking"])

        blocked_report = checks.evaluate({"required": ["lint"], "revision": "r2", "runs": [
            {"check": "e2e", "revision": "r1", "exit": 1, "complete": True},
            {"check": "e2e", "revision": "r1", "exit": 0, "complete": False},
            {"check": "lint", "revision": "r2", "exit": 0, "complete": True}]})
        self.assertEqual(blocked_report["outcome"], "INCOMPLETE")
        self.assertTrue(rows(blocked_report)["e2e"]["prior_failure"])
        self.assertTrue(rows(blocked_report)["e2e"]["blocking"])

    def test_inconclusive_retry_keeps_old_failure_exit(self):
        report = checks.evaluate({"required": ["unit"], "revision": "r2", "runs": [
            {"check": "unit", "revision": "r1", "exit": 9, "complete": True},
            {"check": "unit", "revision": "r1", "exit": 0, "complete": False}]})
        self.assertTrue(rows(report)["unit"]["prior_failure"])
        self.assertEqual(rows(report)["unit"]["exit"], 9)

    def test_order_and_last_failure_code(self):
        report = checks.evaluate({"required": ["suite"], "revision": "r2", "runs": [
            {"check": "suite", "revision": "r2", "exit": code, "complete": done}
            for code, done in [(1, True), (0, True), (3, True), (0, False), (None, False)]]})
        self.assertEqual(rows(report)["suite"]["exit"], 3)


class Assertions(unittest.TestCase):
    def test_private_path_and_snippets_omitted(self):
        data = {"changes": [{"file": "tests/private-name.py", "before": "assert x == 'private-value'",
                             "after": "assert True"}]}
        code, output = invoke("assertion_audit", data)
        self.assertEqual(code, 3)
        self.assertNotIn("private", json.dumps(output))
        self.assertNotIn("assert True", json.dumps(output))
        self.assertEqual(output["review"], ["change-1"])

    def test_independent_hunk_indexes(self):
        changes = [{"file": "test_x.py", "before": a, "after": b} for a, b in
                   [("assert x", ""), ("", "assert x"), (None, "assert z")]]
        result = audit.audit({"changes": changes})
        self.assertEqual(result["review"], ["change-1", "change-3"])
        self.assertEqual(result["inspected"], 3)

    def test_unresolved_signal_integration(self):
        flags = audit.audit({"changes": [{"file": "test_price.py", "before": "assert p == 8",
                                          "after": "assert p > 0"}]})
        evidence = {"revision": "r2", "required": ["unit"], "review": flags["review"],
                    "runs": [{"revision": "r2", "check": "unit", "exit": 0, "complete": True}]}
        self.assertEqual(checks.evaluate(evidence)["outcome"], "INCOMPLETE")
        evidence["review"] = []
        self.assertEqual(checks.evaluate(evidence)["outcome"], "READY")


def evidence_case(case):
    def test(self):
        report = checks.evaluate(case["input"])
        self.assertEqual(report["outcome"], case["outcome"])
        self.assertEqual({key: v["status"] for key, v in rows(report).items()}, case["states"])
        compare_plugin(self, case["input"], report)
    return test


def assertion_case(case):
    def test(self):
        change = case["change"]
        result = audit.audit({"changes": [change]})
        if not case["want"]:
            self.assertFalse(result["findings"])
        else:
            finding, = result["findings"]
            self.assertEqual(finding["line"], change["line"])
            for key, expected in case["want"].items():
                self.assertEqual(finding[key], expected)
        if "reason" not in case["want"]:
            reference = assertion_audit.compare_hunks([(change["file"], change["before"], change["after"])])
            if reference:
                reference.pop("files")
                self.assertEqual(result["findings"], [dict(reference, change=1, line=35)])
            else:
                self.assertFalse(result["findings"])
    return test


for cls, filename, factory in [(Evidence, "evidence", evidence_case), (Assertions, "assertions", assertion_case)]:
    for case in cases(filename):
        setattr(cls, "test_" + case["id"], factory(case))
del cls  # Avoid a second unittest discovery pass for the final class.


class Interfaces(unittest.TestCase):
    def test_return_codes(self):
        for case_id, expected in [("all_required", 0), ("lint_after_failure", 1), ("missing_one", 3)]:
            case = next(row for row in cases("evidence") if row["id"] == case_id)
            code, result = invoke("checks", case["input"])
            self.assertEqual(code, expected)
            self.assertEqual(result["outcome"], case["outcome"])

    def test_zero_signals(self):
        self.assertEqual(invoke("assertion_audit", {"changes": []})[0], 0)

    def test_reject_duplicate_keys(self):
        code, output = invoke("checks", b'{"required":[],"revision":"r1","revision":"r2","runs":[]}')
        self.assertEqual((code, output["outcome"]), (2, "INCOMPLETE"))

    def test_malformed_changes(self):
        for change in ({"file": "test_p.py", "before": "secret"}, {"file": "p", "line": False,
                       "before": "", "after": ""}, 17):
            with self.assertRaises(ValueError):
                audit.audit({"changes": [change]})

    def test_big_input(self):
        for name in ("checks", "assertion_audit"):
            self.assertEqual(invoke(name, b'{"secret":' + b'0' * 1048576)[0], 2)

    def test_do_not_echo_invalid_input(self):
        code, output = invoke("checks", {"revision": "r1", "required": ["x"], "runs": [],
                                        "private-field": "private-value"})
        self.assertEqual(code, 2)
        self.assertNotIn("private", json.dumps(output))

    def test_sensitive_label(self):
        with self.assertRaises(ValueError):
            checks.evaluate({"revision": "r1", "required": ["ghp_exampletestdata123"], "runs": []})

    def test_bad_evidence_types(self):
        run = {"check": "unit", "revision": "r2", "exit": 0, "complete": True}
        base = {"revision": "r2", "required": ["unit"], "runs": [run]}
        for patch in ({"exit": False}, {"complete": 1}, {"executed": -1}, {"executed": True},
                      {"expected": 10}, {"unexpected_skips": 1.2}, {"check": "npm test --token"},
                      {"check": []}, {"revision": {}}, {"raw": "full log"}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                checks.evaluate(dict(base, runs=[dict(run, **patch)]))
        for invalid in (None, [], dict(base, required=["u", "u"]), dict(base, review="u"),
                        dict(base, revision=None), dict(base, runs=[{}]), dict(base, required=[""])):
            with self.assertRaises(ValueError):
                checks.evaluate(invalid)

    def test_invalid_bytes(self):
        self.assertEqual(invoke("checks", b"\xff")[0], 2)

    def test_report_only_fallback(self):
        self.assertEqual(checks.evaluate({"revision": "r", "required": [], "runs": [],
                                         "review": ["no-env"]})["outcome"], "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
