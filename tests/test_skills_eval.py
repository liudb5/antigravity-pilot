"""AGY Pilot 离线 Skill 卫生检查、预算控制与评估集覆盖率测试。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))

from scripts.eval_skills import export_retire_matrix_markdown, run_skill_eval  # noqa: E402


class TestSkillsEvalSuite(unittest.TestCase):
    """防止 Skill 漏写负向边界、AGENTS.md 膨胀或悬空引用回归。"""

    def test_plugin_skills_and_agents_md_pass_hygiene_and_eval_coverage(self) -> None:
        """仓库内全部 Skill、rules/AGENTS.md 与离线评估集必须全部达标。"""
        report = run_skill_eval(PLUGIN_ROOT)
        self.assertTrue(report["passed"], f"Skill 评估未通过: {report['violations']}")
        self.assertGreaterEqual(report["skillCount"], 7)
        self.assertGreaterEqual(report["baselineControlCount"], 2)
        self.assertLessEqual(report["agentsMd"]["lines"], 60)
        for skill_name, metrics in report["skills"].items():
            self.assertTrue(metrics["hasPositiveTrigger"], f"{skill_name} 缺少正向触发描述")
            self.assertTrue(metrics["hasNegativeCase"], f"{skill_name} 缺少负向排除边界")
            self.assertLessEqual(metrics["lines"], 60, f"{skill_name} 超出精简行数预算")

    def test_missing_negative_case_bloated_rules_and_dangling_ref_detected(self) -> None:
        """构造缺负向边界 Skill、超预算 AGENTS.md 与悬空引用时，评估器必须检出违规。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "rules").mkdir()
            (root / "skills" / "demo-skill").mkdir(parents=True)
            (root / "evals").mkdir()

            # 超预算且引用了不存在 Skill 的 AGENTS.md
            (root / "rules" / "AGENTS.md").write_text(
                "参考 `ghost-skill` skill。\n" + ("\n".join(f"- 规则 {i}" for i in range(65))),
                encoding="utf-8",
            )
            # 缺少负向边界的 Skill
            (root / "skills" / "demo-skill" / "SKILL.md").write_text(
                "---\nname: demo-skill\ndescription: 当需要演示时使用。\n---\n\n# Demo\n",
                encoding="utf-8",
            )
            (root / "evals" / "skill_eval_cases.json").write_text(
                json.dumps(
                    {
                        "version": "1.0.0",
                        "budgets": {"maxAgentsMdLines": 60, "minPositivePerSkill": 1, "minNegativePerSkill": 1},
                        "cases": [
                            {
                                "id": "pos-1",
                                "targetSkill": "demo-skill",
                                "expectedTrigger": True,
                                "prompt": "演示一下",
                                "retireCheckQuestion": "无 skill 能否完成？",
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            report = run_skill_eval(root)
            self.assertFalse(report["passed"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("missing_negative_case", rules)
            self.assertIn("agents_md_lines_budget", rules)
            self.assertIn("dangling_skill_reference", rules)
            self.assertIn("insufficient_negative_cases", rules)
            self.assertIn("insufficient_control_cases", rules)

    def test_cli_eval_and_export_retire_matrix(self) -> None:
        """验证 eval_skills.py CLI 默认审计退出码 0，且支持导出 Retire 对照矩阵。"""
        proc = subprocess.run(
            [sys.executable, str(PLUGIN_ROOT / "scripts" / "eval_skills.py")],
            text=True,
            capture_output=True,
            check=True,
            timeout=15,
        )
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["passed"])

        matrix = export_retire_matrix_markdown(PLUGIN_ROOT)
        self.assertIn("# AGY Pilot Skill 触发与退化（Retire）评估矩阵", matrix)
        self.assertIn("## `session-handoff`", matrix)
        self.assertIn("## `outer-loop-learn`", matrix)


if __name__ == "__main__":
    unittest.main()
