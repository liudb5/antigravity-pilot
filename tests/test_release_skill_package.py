"""Local distribution checks. No downloads, external services or real installations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import package_skill, verify_skill

EVAL = ROOT / "evals" / package_skill.NAME


def load_module(name):
    spec = importlib.util.spec_from_file_location(name, EVAL / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_data(name):
    return json.loads((EVAL / (name + ".json")).read_text(encoding="utf-8"))


class Distribution(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dist = Path(tmp.name)

    def test_build_is_reproducible(self):
        first = package_skill.build(self.dist).read_bytes()
        self.assertEqual(first, package_skill.build(self.dist).read_bytes())

    def test_no_plugin_side_effects(self):
        original = self.dist / "SHA256SUMS.txt"
        original.write_bytes(b"saved")
        archive = package_skill.build(self.dist)
        self.assertEqual(original.read_bytes(), b"saved")
        with ZipFile(archive) as package:
            files = package.namelist()
            self.assertEqual([p for p in files if p.endswith("SKILL.md")], [package_skill.NAME + "/SKILL.md"])
            self.assertEqual({p.split("/")[0] for p in files}, {package_skill.NAME})
            self.assertFalse(any(p.endswith("plugin.json") or "hooks/" in p for p in files))

    def test_package_outside_checkout(self):
        package_skill.build(self.dist)
        verify_skill.verify(self.dist)
        skill_md = (package_skill.SOURCE / "SKILL.md").read_text(encoding="utf-8")
        openai_yaml = (package_skill.SOURCE / "agents/openai.yaml").read_text(encoding="utf-8")
        self.assertIn("license: MIT", skill_md)
        self.assertIn("compatibility:", skill_md)
        self.assertIn("allow_implicit_invocation: true", openai_yaml)

    def test_fail_on_bad_digest(self):
        package = package_skill.build(self.dist)
        package.write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify_skill.verify_archive(self.dist)

    def test_reject_unexpected_entries_even_with_valid_digest(self):
        package = package_skill.build(self.dist)
        with ZipFile(package, "a") as archive:
            archive.writestr("extra/SKILL.md", b"extra")
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        package.with_suffix(".zip.sha256").write_text(f"{digest}  {package.name}", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "Unexpected ZIP"):
            verify_skill.verify_archive(self.dist)

    def test_stale_adapter_can_be_resynced_without_changing_cli(self):
        source = (package_skill.SOURCE / "scripts/assertion_audit.py").read_text(encoding="utf-8")
        modified = "outdated\n" + package_skill.MARKER + source.split(package_skill.MARKER)[1]
        self.assertNotEqual(source, modified)
        self.assertEqual(package_skill.shared_adapter(modified), source)

    def test_only_expected_dependencies(self):
        for bad in ("import requests", "import subprocess", "from . import core",
                    "open('file')", "import os\nos.system('example')"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                package_skill.check_script("example", bad)

    def test_source_size_budget(self):
        with self.assertRaises(ValueError):
            package_skill.check_script("oversize", "#" * 20000)

    def test_examples_round_trip(self):
        text = (package_skill.SOURCE / "references/evidence-format.md").read_text(encoding="utf-8")
        changes, evidence = [json.loads(raw) for raw in re.findall(r"```json\n([\s\S]*?)```", text)]
        for name in ("assertion_audit", "checks"):
            path = package_skill.SOURCE / "scripts" / (name + ".py")
            spec = importlib.util.spec_from_file_location("example_" + name, path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if name == "assertion_audit":
                self.assertEqual(module.audit(changes)["review"], evidence["review"])
            else:
                result = module.evaluate(evidence)
                self.assertEqual(result["outcome"], "BLOCKED")
                self.assertEqual([len(result[k]) for k in ("Passed", "Failed", "Untested")], [2, 1, 2])


class BehaviorInputs(unittest.TestCase):
    def test_balanced_selection_cases(self):
        prompts = load_data("triggers")
        self.assertEqual(len(prompts), len({p["id"] for p in prompts}))
        for value in (True, False):
            self.assertGreaterEqual(sum(p["activate"] == value for p in prompts), 12)

    def test_reproduce_blind_project_inputs(self):
        questions = load_module("make_review_cases").questions()
        observed = load_data("observations")
        self.assertEqual({c["id"] for c in questions["reviews"]}, set(observed["targets"]))
        digest = hashlib.sha256(json.dumps(questions, sort_keys=True).encode()).hexdigest()
        self.assertEqual(digest, observed["questionsSha256"])

    def test_score_rejects_missing_or_unknown_samples(self):
        score = load_module("score").score
        data = load_data("observations")
        prompts = load_data("triggers")
        self.assertEqual(score(data, prompts)["reviews"], len(data["targets"]))
        with self.assertRaises(ValueError):
            score(dict(data, on={}), prompts)
        with self.assertRaises(ValueError):
            score(dict(data, activate=["no-such-prompt"]), prompts)

    def test_false_ready_is_counted_separately(self):
        score = load_module("score").score
        result = score({"targets": {"a": "INCOMPLETE"}, "on": {"a": "READY"}, "off": {"a": "BLOCKED"},
                        "activate": ["n"]}, [{"id": "n", "activate": False}])
        self.assertEqual(result["on"]["falseReady"], ["a"])
        self.assertEqual(result["off"]["falseReady"], [])
        self.assertEqual(result["selection"]["unexpected"], ["n"])


if __name__ == "__main__":
    unittest.main()
