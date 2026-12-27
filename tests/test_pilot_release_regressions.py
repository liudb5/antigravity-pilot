"""Synthetic checkout events. Four of these six checks failed on de07c92."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import build_session_handoff_markdown
from hooks.test_audit import detect_test_assertion_weakening as audit


class TestReleaseEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.data = self.workspace / "state"
        self.conv = "release-evidence"
        self.required = "npm run typecheck && npm test"
        save_config({"deliveryTestGate": True, "deliveryTestCmd": self.required},
                    data_dir=self.data)
        self.send("PreInvocation", lastUserInput="Verify order total")
        self.send("PostToolUse", toolCall={
            "name": "edit_file", "args": {"Path": str(self.workspace / "order.ts")}
        })

    def send(self, event, **fields):
        return process_hook_event({
            "conversationId": self.conv, "workspacePaths": [str(self.workspace)],
            "hookEventName": event, **fields
        }, data_dir=self.data)

    def record(self, command, error=""):
        extra = {} if error else {"exitCode": 0}
        self.send("PostToolUse", error=error, toolCall={
            "name": "run_command", "args": {"CommandLine": command}
        }, **extra)

    def stop(self):
        return self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

    def test_lint_cannot_resolve_a_unit_test_failure(self):
        self.record("npm test", "exit status 1")
        self.record("npm run lint")
        self.assertEqual(self.stop().get("decision"), "continue",
                         "The failed npm test must remain unresolved.")

    def test_handoff_preserves_failed_suite(self):
        self.record("npm test", "exit status 1")
        self.record("npm run lint")
        report = build_session_handoff_markdown(self.conv, data_dir=self.data)["markdown"]
        self.assertIn("npm test", report,
                      "The handoff lost the outstanding failure after lint passed.")

    def test_complete_required_rerun_resolves_failure(self):
        self.record("npm test", "exit status 1")
        self.record(self.required)
        self.assertNotEqual(self.stop().get("decision"), "continue")


class TestAssertionReview(unittest.TestCase):
    path = "tests/test_order.py"

    def test_pure_deletion_is_an_edit(self):
        target = "    assert total == 100\n"
        edit = {"Path": self.path, "Target": target, "Replacement": ""}
        self.assertIsNotNone(audit("edit_file", edit),
                             "Deletion is represented by an empty string.")

    def test_different_tests_do_not_cancel_each_other(self):
        hunks = [
            {"target": "def test_total():\n    assert total == 100\n",
             "replacement": "def test_total():\n    pass\n"},
            {"target": "def test_tax():\n    assert tax > 0\n",
             "replacement": "def test_tax():\n    assert tax > 0\n    assert tax == 5\n"},
        ]
        event = {"edits": [{"path": self.path, "hunks": hunks}]}
        self.assertIsNotNone(audit("apply_edits", event),
                             "An extra assertion in test_tax cannot cover test_total.")

    def test_equal_check_with_new_comment_is_safe(self):
        self.assertIsNone(audit("edit_file", {
            "Path": self.path, "Target": "assert total == 100\n",
            "Replacement": "# check the total\nassert total == 100\n"
        }))


if __name__ == "__main__":
    unittest.main(verbosity=2)
