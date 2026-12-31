"""AGY Pilot 统一 Antigravity 官方模型目录与方案 A1 缓存友好选型映射（纯标准库，零外联）。"""

from __future__ import annotations

from typing import Any

# 官方思考力度档位（有序）与桌面中文菜单标签
EFFORT_LEVELS: tuple[str, ...] = ("low", "medium", "high", "xhigh")
EFFORT_LABELS: dict[str, str] = {
    "low": "低",
    "medium": "中",
    "high": "高",
    "xhigh": "极高",
}
LABEL_TO_EFFORT: dict[str, str] = {label: level for level, label in EFFORT_LABELS.items()}

# Antigravity 官方最新模型能力表（对齐 https://antigravity.google/docs/models.md）
ANTIGRAVITY_MODELS: dict[str, dict[str, Any]] = {
    "Gemini Helium": {
        "cli_id": "gemini-helium",
        "tiers": ("low", "medium", "high", "xhigh"),
        "paid_only": False,
        "desktop_picker": True,
    },
    "Gemini Hydrogen": {
        "cli_id": "gemini-4-hydrogen",
        "tiers": ("low", "medium", "high", "xhigh"),
        "paid_only": False,
        "desktop_picker": True,
    },
    "Gemini Neon": {
        "cli_id": "gemini-4-neon",
        "tiers": ("low", "medium", "high", "xhigh"),
        "paid_only": True,
        "desktop_picker": True,
    },
    "Gemini Carbon": {
        "cli_id": "gemini-4-carbon",
        "tiers": ("low", "medium", "high"),
        "paid_only": True,
        "desktop_picker": True,
    },
    "Gemini Argon": {
        "cli_id": "gemini-4-argon",
        "tiers": ("low", "medium", "high"),
        "paid_only": True,
        "desktop_picker": True,
    },
    "Claude Opus 5.5": {
        "cli_id": "claude-opus-5.5",
        "tiers": ("low", "medium", "high"),
        "paid_only": True,
        "desktop_picker": False,
    },
    "Claude Sonnet 5.5": {
        "cli_id": "claude-sonnet-5.5",
        "tiers": ("low", "medium", "high"),
        "paid_only": True,
        "desktop_picker": False,
    },
    "Orchestrator": {
        "cli_id": "gemini-pro-orchestrator",
        "tiers": ("roles",),
        "paid_only": True,
        "desktop_picker": False,
    },
}

# 桌面主模型选择器可识别的 Gemini 模型族及其合法中文力度元组（严格拒绝 Carbon/Argon 极高）
DESKTOP_RECOGNIZED_FAMILIES: dict[str, tuple[str, ...]] = {
    name: tuple(EFFORT_LABELS[t] for t in spec["tiers"])
    for name, spec in ANTIGRAVITY_MODELS.items()
    if spec.get("desktop_picker")
}

# CLI 模型 ID 与桌面族名互转（供 desktop_submit 与日志核验共用）
CLI_ID_TO_FAMILY: dict[str, str] = {
    spec["cli_id"]: name
    for name, spec in ANTIGRAVITY_MODELS.items()
    if spec.get("desktop_picker")
}
FAMILY_TO_CLI_ID: dict[str, str] = {name: cli_id for cli_id, name in CLI_ID_TO_FAMILY.items()}
CLI_SUPPORTED_TIERS: dict[str, tuple[str, ...]] = {
    spec["cli_id"]: tuple(spec["tiers"])
    for spec in ANTIGRAVITY_MODELS.values()
    if spec.get("desktop_picker")
}

# 方案 A1：默认全 4 档留在 Gemini Helium 单模型族吃满 Prompt Cache；仅 pro_ultra 极高升 Gemini Neon
TASK_MODELS: dict[str, tuple[str, str]] = {
    "medium": ("Gemini Helium (Medium)", "多条件实现、边界处理"),
    "high": ("Gemini Helium (High)", "疑难诊断、算法或架构权衡"),
    "xhigh": ("Gemini Helium (XHigh)", "跨系统故障与多重不变量证明"),
}
PRO_ULTRA_TASK_MODELS: dict[str, tuple[str, str]] = {
    **TASK_MODELS,
    "xhigh": ("Gemini Neon (XHigh)", "跨系统故障与多重不变量证明"),
}


def effective_account_tier(config: dict[str, Any] | None) -> str:
    """自动选型仅采信个人全局 accountTier，防止不可信工作区提升免费账号配额消耗。"""
    if not isinstance(config, dict):
        return "free"
    tier = config.get("_trustedAccountTier", config.get("accountTier", "free"))
    return "pro_ultra" if tier == "pro_ultra" else "free"


def task_models_for_tier(account_tier: str = "free") -> dict[str, tuple[str, str]]:
    """按账号档位返回方案 A1 的子 Agent 按需升档模型映射。"""
    return PRO_ULTRA_TASK_MODELS if account_tier == "pro_ultra" else TASK_MODELS


def desktop_models_for_tier(account_tier: str = "free") -> dict[str, tuple[str, str]]:
    """按账号档位返回方案 A1 的桌面主模型映射（默认全档 Gemini Helium，pro_ultra 仅极高升 Neon）。"""
    xhigh_family = "Gemini Neon" if account_tier == "pro_ultra" else "Gemini Helium"
    return {
        "low": ("Gemini Helium", "低"),
        "medium": ("Gemini Helium", "中"),
        "high": ("Gemini Helium", "高"),
        "xhigh": (xhigh_family, "极高"),
    }


def parse_picker_model(model: str) -> tuple[str, str] | None:
    """解析桌面模型菜单文本为 (模型族, 英文力度)，严格拒绝 Carbon/Argon 极高等非法组合。"""
    if not isinstance(model, str):
        return None
    family, sep, label = model.rpartition(" ")
    if not sep or family not in DESKTOP_RECOGNIZED_FAMILIES or label not in DESKTOP_RECOGNIZED_FAMILIES[family]:
        return None
    return family, LABEL_TO_EFFORT[label]


def format_model_display(family: str, effort: str) -> str:
    """将模型族与英文或中文力度格式化为清晰展示文本。"""
    if family == "Orchestrator":
        return "Orchestrator（Neon 规划 + Helium 执行）"
    if effort in EFFORT_LABELS:
        return f"{family} · {EFFORT_LABELS[effort]}"
    if effort:
        return f"{family} · {effort}"
    return family
