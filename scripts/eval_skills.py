#!/usr/bin/env python3
"""AGY Pilot 离线 Skill 卫生检查与退化（Retire）评估脚本（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent

_POSITIVE_TRIGGER_RE = re.compile(r"(当.+时|用于|适用于|use when|when\s+)", re.IGNORECASE)
_NEGATIVE_TRIGGER_RE = re.compile(
    r"(不适用|不要加载|切勿使用|don't use|do not use|not for)", re.IGNORECASE
)
_SKILL_REF_RE = re.compile(r"`([a-z0-9][a-z0-9-]{1,48})`\s*skill\b", re.IGNORECASE)


def parse_frontmatter(text: str) -> tuple[dict[str, str], str, list[str]]:
    """无第三方依赖解析 SKILL.md 顶部 YAML frontmatter（支持简单 key: value 与折叠块）。"""
    errors: list[str] = []
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, ["缺少顶部 YAML frontmatter 起始标记 ---"]

    end_idx = -1
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx < 0:
        return {}, text, ["缺少 YAML frontmatter 结束标记 ---"]

    meta: dict[str, str] = {}
    current_key: str | None = None
    block_lines: list[str] = []

    def _flush() -> None:
        nonlocal current_key, block_lines
        if current_key is not None:
            meta[current_key] = " ".join(s.strip() for s in block_lines if s.strip()).strip()
        current_key = None
        block_lines = []

    for raw in lines[1:end_idx]:
        if current_key is not None and (raw.startswith(" ") or raw.startswith("\t")):
            block_lines.append(raw)
            continue
        _flush()
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in raw:
            errors.append(f"无法解析 frontmatter 行: {raw}")
            continue
        key, val = raw.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in (">", "|", ">-", "|-"):
            current_key = key
            block_lines = []
        else:
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            meta[key] = val
    _flush()

    body = "\n".join(lines[end_idx + 1 :])
    return meta, body, errors


def _load_eval_dataset(dataset_path: Path) -> tuple[dict[str, Any], list[str]]:
    if not dataset_path.is_file():
        return {}, [f"缺少离线评估用例文件: {dataset_path}"]
    try:
        data = json.loads(dataset_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, [f"评估用例 JSON 解析失败: {exc}"]
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        return {}, ["评估用例文件必须包含顶层 cases 数组"]
    return data, []


def run_skill_eval(
    plugin_root: Path | None = None,
    dataset_path: Path | None = None,
) -> dict[str, Any]:
    """执行 Skill 静态卫生审计、常驻规则预算检验与离线用例覆盖率审计。"""
    root = (plugin_root or _PLUGIN_ROOT).resolve()
    eval_file = dataset_path or (root / "evals" / "skill_eval_cases.json")
    dataset, dataset_errors = _load_eval_dataset(eval_file)

    budgets_raw = dataset.get("budgets") if isinstance(dataset.get("budgets"), dict) else {}
    max_agents_lines = int(budgets_raw.get("maxAgentsMdLines", 60))
    max_agents_chars = int(budgets_raw.get("maxAgentsMdChars", 3200))
    max_skill_lines = int(budgets_raw.get("maxSkillLines", 60))
    max_desc_chars = int(budgets_raw.get("maxDescriptionChars", 240))
    min_pos = int(budgets_raw.get("minPositivePerSkill", 1))
    min_neg = int(budgets_raw.get("minNegativePerSkill", 1))
    min_ctrl = int(budgets_raw.get("minBaselineControlCases", 1))

    violations: list[dict[str, Any]] = [
        {"scope": "dataset", "rule": "load_error", "detail": err} for err in dataset_errors
    ]

    # 1. 校验 skills/* 目录卫生与负向触发边界
    skills_dir = root / "skills"
    discovered_skills: dict[str, dict[str, Any]] = {}
    referenced_skills: list[tuple[str, str]] = []

    if not skills_dir.is_dir():
        violations.append({"scope": "skills", "rule": "missing_dir", "detail": "缺少 skills 目录"})
    else:
        for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
            skill_md = skill_dir / "SKILL.md"
            rel_path = skill_md.relative_to(root).as_posix()
            if not skill_md.is_file():
                violations.append(
                    {"scope": skill_dir.name, "rule": "missing_skill_md", "detail": f"缺少 {rel_path}"}
                )
                continue

            raw_text = skill_md.read_text(encoding="utf-8")
            line_count = len(raw_text.splitlines())
            meta, body, fm_errors = parse_frontmatter(raw_text)
            for err in fm_errors:
                violations.append({"scope": rel_path, "rule": "frontmatter", "detail": err})

            name = meta.get("name", "")
            desc = meta.get("description", "")
            if name != skill_dir.name:
                violations.append(
                    {
                        "scope": rel_path,
                        "rule": "name_mismatch",
                        "detail": f"frontmatter name({name!r}) 与目录名({skill_dir.name!r})不一致",
                    }
                )
            if not desc:
                violations.append(
                    {"scope": rel_path, "rule": "missing_description", "detail": "缺少 description"}
                )
            else:
                if len(desc) > max_desc_chars:
                    violations.append(
                        {
                            "scope": rel_path,
                            "rule": "description_too_long",
                            "detail": f"description 长度 {len(desc)} 超出上限 {max_desc_chars}",
                        }
                    )
                if not _POSITIVE_TRIGGER_RE.search(desc):
                    violations.append(
                        {
                            "scope": rel_path,
                            "rule": "missing_positive_trigger",
                            "detail": "description 缺少清晰的正向触发条件（如“当…时使用”）",
                        }
                    )
                if not _NEGATIVE_TRIGGER_RE.search(desc):
                    violations.append(
                        {
                            "scope": rel_path,
                            "rule": "missing_negative_case",
                            "detail": "description 缺少显式负向排除边界（如“不适用：…”）",
                        }
                    )
            if line_count > max_skill_lines:
                violations.append(
                    {
                        "scope": rel_path,
                        "rule": "skill_too_long",
                        "detail": f"行数 {line_count} 超出精简预算 {max_skill_lines}",
                    }
                )
            if not body.strip():
                violations.append(
                    {"scope": rel_path, "rule": "empty_body", "detail": "SKILL.md 正文为空"}
                )

            for ref in _SKILL_REF_RE.findall(body):
                referenced_skills.append((rel_path, ref))

            discovered_skills[skill_dir.name] = {
                "path": rel_path,
                "lines": line_count,
                "descriptionChars": len(desc),
                "hasPositiveTrigger": bool(_POSITIVE_TRIGGER_RE.search(desc)),
                "hasNegativeCase": bool(_NEGATIVE_TRIGGER_RE.search(desc)),
            }

    # 2. 校验 rules/AGENTS.md 常驻上下文预算与内部 Skill 引用
    agents_md = root / "rules" / "AGENTS.md"
    agents_metrics: dict[str, Any] = {"exists": agents_md.is_file(), "lines": 0, "chars": 0}
    if not agents_md.is_file():
        violations.append(
            {"scope": "rules/AGENTS.md", "rule": "missing_agents_md", "detail": "缺少 rules/AGENTS.md"}
        )
    else:
        agents_text = agents_md.read_text(encoding="utf-8")
        agents_lines = len(agents_text.splitlines())
        agents_chars = len(agents_text)
        agents_metrics = {"exists": True, "lines": agents_lines, "chars": agents_chars}
        if agents_lines > max_agents_lines:
            violations.append(
                {
                    "scope": "rules/AGENTS.md",
                    "rule": "agents_md_lines_budget",
                    "detail": f"行数 {agents_lines} 超出强模型减负预算 {max_agents_lines}",
                }
            )
        if agents_chars > max_agents_chars:
            violations.append(
                {
                    "scope": "rules/AGENTS.md",
                    "rule": "agents_md_chars_budget",
                    "detail": f"字符数 {agents_chars} 超出强模型减负预算 {max_agents_chars}",
                }
            )
        for ref in _SKILL_REF_RE.findall(agents_text):
            referenced_skills.append(("rules/AGENTS.md", ref))

    for src_file, ref_name in referenced_skills:
        if ref_name not in discovered_skills:
            violations.append(
                {
                    "scope": src_file,
                    "rule": "dangling_skill_reference",
                    "detail": f"引用了不存在的 Skill: {ref_name}",
                }
            )

    # 3. 校验离线评估集覆盖率与结构完整性
    cases = dataset.get("cases", []) if isinstance(dataset.get("cases"), list) else []
    seen_ids: set[str] = set()
    coverage: dict[str, dict[str, int]] = {
        name: {"positive": 0, "negative": 0} for name in discovered_skills
    }
    baseline_controls = 0

    for item in cases:
        if not isinstance(item, dict):
            violations.append({"scope": "dataset", "rule": "invalid_case", "detail": "用例必须为对象"})
            continue
        case_id = str(item.get("id") or "").strip()
        if not case_id or case_id in seen_ids:
            violations.append(
                {"scope": "dataset", "rule": "duplicate_or_empty_id", "detail": f"非法或重复用例 ID: {case_id!r}"}
            )
            continue
        seen_ids.add(case_id)

        target = item.get("targetSkill")
        expected = item.get("expectedTrigger")
        prompt = str(item.get("prompt") or "").strip()
        if not prompt or not isinstance(expected, bool):
            violations.append(
                {"scope": case_id, "rule": "invalid_case_fields", "detail": "缺少 prompt 或布尔 expectedTrigger"}
            )
            continue

        if target is None:
            if expected is not False:
                violations.append(
                    {"scope": case_id, "rule": "control_case_must_be_false", "detail": "无 Skill 对照用例 expectedTrigger 必须为 false"}
                )
            else:
                baseline_controls += 1
        elif target not in discovered_skills:
            violations.append(
                {"scope": case_id, "rule": "unknown_target_skill", "detail": f"用例指向不存在的 Skill: {target}"}
            )
        else:
            if expected:
                coverage[target]["positive"] += 1
                if not str(item.get("retireCheckQuestion") or "").strip():
                    violations.append(
                        {
                            "scope": case_id,
                            "rule": "missing_retire_question",
                            "detail": "正例缺少 retireCheckQuestion（无 Skill 退化对照问项）",
                        }
                    )
            else:
                coverage[target]["negative"] += 1

    for skill_name, counts in coverage.items():
        if counts["positive"] < min_pos:
            violations.append(
                {
                    "scope": skill_name,
                    "rule": "insufficient_positive_cases",
                    "detail": f"正例数 {counts['positive']} 低于要求 {min_pos}",
                }
            )
        if counts["negative"] < min_neg:
            violations.append(
                {
                    "scope": skill_name,
                    "rule": "insufficient_negative_cases",
                    "detail": f"负例数 {counts['negative']} 低于要求 {min_neg}",
                }
            )

    if baseline_controls < min_ctrl:
        violations.append(
            {
                "scope": "dataset",
                "rule": "insufficient_control_cases",
                "detail": f"常规无 Skill 对照用例数 {baseline_controls} 低于要求 {min_ctrl}",
            }
        )

    return {
        "passed": len(violations) == 0,
        "skillCount": len(discovered_skills),
        "caseCount": len(cases),
        "baselineControlCount": baseline_controls,
        "agentsMd": agents_metrics,
        "skills": discovered_skills,
        "coverage": coverage,
        "violations": violations,
    }


def export_retire_matrix_markdown(
    plugin_root: Path | None = None,
    dataset_path: Path | None = None,
) -> str:
    """导出可用于新模型迭代对照的『有 Skill vs 无 Skill（Retire 基线）』评分表。"""
    root = (plugin_root or _PLUGIN_ROOT).resolve()
    eval_file = dataset_path or (root / "evals" / "skill_eval_cases.json")
    dataset, errors = _load_eval_dataset(eval_file)
    if errors:
        raise ValueError("; ".join(errors))

    cases = dataset.get("cases", [])
    by_skill: dict[str, list[dict[str, Any]]] = {}
    controls: list[dict[str, Any]] = []
    for item in cases:
        target = item.get("targetSkill")
        if target is None:
            controls.append(item)
        else:
            by_skill.setdefault(str(target), []).append(item)

    lines: list[str] = [
        "# AGY Pilot Skill 触发与退化（Retire）评估矩阵",
        "",
        "> 用法：每当升级新一代前沿模型时，先**不加载对应 Skill** 跑一遍正例与对照问项；若模型无 Skill 仍连续稳定达标，说明能力已被模型原生内化，可考虑精简或 Retire 该 Skill。",
        "",
    ]
    for skill_name in sorted(by_skill):
        lines.append(f"## `{skill_name}`")
        lines.append("")
        lines.append("| 用例 | 类型 | 测试输入 | 无 Skill 对照问项 / 判定基准 | 结论（保留/精简/Retire） |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for item in by_skill[skill_name]:
            kind = "正例（应触发）" if item.get("expectedTrigger") else "负例（禁触发）"
            prompt = str(item.get("prompt") or "").replace("|", "\\|")
            check = str(item.get("retireCheckQuestion") or item.get("rationale") or "").replace("|", "\\|")
            lines.append(f"| `{item.get('id')}` | {kind} | {prompt} | {check} | [ ] |")
        lines.append("")

    if controls:
        lines.append("## 常规 L0 无 Skill 对照组（全部 Skill 均不应触发）")
        lines.append("")
        lines.append("| 用例 | 测试输入 | 预期 |")
        lines.append("| :--- | :--- | :--- |")
        for item in controls:
            prompt = str(item.get("prompt") or "").replace("|", "\\|")
            lines.append(f"| `{item.get('id')}` | {prompt} | 不加载任何 Skill，直接执行 |")
        lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="AGY Pilot 离线 Skill 卫生与退化评估工具（零外联）")
    parser.add_argument(
        "--export-retire-matrix",
        action="store_true",
        help="导出 Markdown 格式的有/无 Skill 退化（Retire）对照评分表",
    )
    args = parser.parse_args()

    if args.export_retire_matrix:
        sys.stdout.write(export_retire_matrix_markdown() + "\n")
        return 0

    report = run_skill_eval()
    sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
