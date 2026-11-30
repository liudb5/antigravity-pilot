"""AGY Pilot 配置加载、校验与本地原子持久化模块（零网络依赖）。"""

from __future__ import annotations

import copy
import json
import os
import re
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

# 未展开占位符匹配（例如 "${PLUGIN_DATA}"）
_UNEXPANDED_PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z0-9_]+\}")

# 默认敏感路径匹配模式（自动放行 .env.example 等模板文件）
DEFAULT_SENSITIVE_PATTERNS: list[str] = [
    ".env",
    ".env.*",
    "~/.ssh/",
    "*.pem",
    "*.key",
    "*.p12",
    "*credentials*",
    "*secret*",
    "~/.aws/",
    "~/.kube/config",
    "~/.npmrc",
    "~/.pypirc",
]

VALID_ROUTING_MODES = ("auto", "plan_first", "guard_only")
VALID_ACCOUNT_TIERS = ("free", "pro_ultra")
VALID_GUARD_MODES = ("deny", "force_ask", "off")
VALID_BADGE_MODES = ("all", "non_trivial", "off")
VALID_HOOK_NOTICE_MODES = ("all", "events_only", "off")

DEFAULT_CONFIG: dict[str, Any] = {
    "routingMode": "auto",
    "accountTier": "free",
    "routingBadgeMode": "all",
    "hookNoticeMode": "all",
    "nextPromptPredictions": False,
    "quotaSaverMode": False,
    "maxRetries": 3,
    "deliveryTestGate": False,
    "deliveryTestCmd": "",
    "planApprovalGuard": True,
    "circuitBreakerThreshold": 3,
    "privacyGuardMode": "deny",
    "outboundNetworkGuard": "force_ask",
    "dangerousCommandGuard": "force_ask",
    "sensitivePathPatterns": list(DEFAULT_SENSITIVE_PATTERNS),
    "sensitivePathAllowlist": [],
}


def resolve_plugin_root() -> Path:
    """解析当前插件根目录路径。"""
    env_root = os.environ.get("PLUGIN_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    return Path(__file__).resolve().parent.parent


def _is_unexpanded_placeholder(raw: str) -> bool:
    """判断路径字符串是否包含未展开的环境变量占位符。"""
    text = raw.strip()
    return text.startswith("${") or bool(_UNEXPANDED_PLACEHOLDER_RE.search(text))


def resolve_data_dir(explicit_dir: str | Path | None = None) -> Path:
    """解析插件本地持久化数据目录（优先使用显式参数或 PLUGIN_DATA，忽略未展开占位符）。"""
    target: Path | None = None
    if explicit_dir:
        raw_explicit = str(explicit_dir).strip()
        if raw_explicit and not _is_unexpanded_placeholder(raw_explicit):
            target = Path(raw_explicit).expanduser()
    if target is None:
        env_data = os.environ.get("PLUGIN_DATA", "").strip()
        if env_data and not _is_unexpanded_placeholder(env_data):
            target = Path(env_data).expanduser()
        else:
            target = Path.home() / ".gemini" / "antigravity" / "plugin_data" / "agy-pilot"
    target.mkdir(parents=True, exist_ok=True)
    return target


@contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """跨平台文件排他锁，保护多进程/多线程对状态与配置文件的读-改-写。"""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fp = lock_path.open("a+", encoding="utf-8")
    locked_mode = ""
    try:
        try:
            import fcntl  # noqa: PLC0415

            fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
            locked_mode = "fcntl"
        except (ImportError, OSError):
            try:
                import msvcrt  # noqa: PLC0415

                fp.seek(0)
                msvcrt.locking(fp.fileno(), msvcrt.LK_LOCK, 1)
                locked_mode = "msvcrt"
            except (ImportError, OSError):
                locked_mode = ""
        yield
    finally:
        try:
            if locked_mode == "fcntl":
                import fcntl  # noqa: PLC0415

                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
            elif locked_mode == "msvcrt":
                import msvcrt  # noqa: PLC0415

                fp.seek(0)
                msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        fp.close()


def _clamp_int(value: Any, minimum: int, maximum: int, fallback: int) -> int:
    """将整型配置安全钳制在合法区间内。"""
    try:
        num = int(value)
    except (TypeError, ValueError):
        return fallback
    return max(minimum, min(maximum, num))


def _normalize_str_list(value: Any, fallback: list[str]) -> list[str]:
    """规范化字符串数组配置，去除空值与重复项。"""
    if not isinstance(value, list):
        return list(fallback)
    seen: set[str] = set()
    result: list[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def normalize_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """按严格 Schema 规范化配置对象，忽略未知异常类型。"""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg

    if raw.get("routingMode") in VALID_ROUTING_MODES:
        cfg["routingMode"] = raw["routingMode"]
    if raw.get("accountTier") in VALID_ACCOUNT_TIERS:
        cfg["accountTier"] = raw["accountTier"]
    if raw.get("routingBadgeMode") in VALID_BADGE_MODES:
        cfg["routingBadgeMode"] = raw["routingBadgeMode"]
    if raw.get("hookNoticeMode") in VALID_HOOK_NOTICE_MODES:
        cfg["hookNoticeMode"] = raw["hookNoticeMode"]

    cfg["maxRetries"] = _clamp_int(raw.get("maxRetries"), 0, 50, cfg["maxRetries"])
    cfg["circuitBreakerThreshold"] = _clamp_int(
        raw.get("circuitBreakerThreshold"), 1, 20, cfg["circuitBreakerThreshold"]
    )

    if isinstance(raw.get("deliveryTestGate"), bool):
        cfg["deliveryTestGate"] = raw["deliveryTestGate"]
    if isinstance(raw.get("deliveryTestCmd"), str):
        cfg["deliveryTestCmd"] = raw["deliveryTestCmd"].strip()[:300]
    if isinstance(raw.get("planApprovalGuard"), bool):
        cfg["planApprovalGuard"] = raw["planApprovalGuard"]
    if isinstance(raw.get("nextPromptPredictions"), bool):
        cfg["nextPromptPredictions"] = raw["nextPromptPredictions"]
    if isinstance(raw.get("quotaSaverMode"), bool):
        cfg["quotaSaverMode"] = raw["quotaSaverMode"]

    for guard_key in ("privacyGuardMode", "outboundNetworkGuard", "dangerousCommandGuard"):
        if raw.get(guard_key) in VALID_GUARD_MODES:
            cfg[guard_key] = raw[guard_key]

    if "sensitivePathPatterns" in raw:
        cfg["sensitivePathPatterns"] = _normalize_str_list(
            raw["sensitivePathPatterns"], DEFAULT_SENSITIVE_PATTERNS
        )
    if "sensitivePathAllowlist" in raw:
        cfg["sensitivePathAllowlist"] = _normalize_str_list(raw["sensitivePathAllowlist"], [])

    return cfg


_ENUM_FIELDS: dict[str, tuple[str, ...]] = {
    "routingMode": VALID_ROUTING_MODES,
    "accountTier": VALID_ACCOUNT_TIERS,
    "routingBadgeMode": VALID_BADGE_MODES,
    "hookNoticeMode": VALID_HOOK_NOTICE_MODES,
    "privacyGuardMode": VALID_GUARD_MODES,
    "outboundNetworkGuard": VALID_GUARD_MODES,
    "dangerousCommandGuard": VALID_GUARD_MODES,
}

_INT_RANGES: dict[str, tuple[int, int]] = {
    "maxRetries": (0, 50),
    "circuitBreakerThreshold": (1, 20),
}

_BOOL_FIELDS: frozenset[str] = frozenset(
    {"deliveryTestGate", "planApprovalGuard", "nextPromptPredictions", "quotaSaverMode"}
)
_LIST_FIELDS: frozenset[str] = frozenset({"sensitivePathPatterns", "sensitivePathAllowlist"})


def validate_config_patch(patch: Any) -> tuple[dict[str, Any], list[str]]:
    """严格校验配置补丁字段与取值范围，返回 (合法补丁字典, 错误列表)。"""
    if not isinstance(patch, dict):
        return {}, ["配置补丁必须是 JSON 对象"]

    cleaned: dict[str, Any] = {}
    errors: list[str] = []

    for key, val in patch.items():
        if key not in DEFAULT_CONFIG:
            errors.append(f"未知配置项: {key}")
            continue

        if key in _ENUM_FIELDS:
            allowed = _ENUM_FIELDS[key]
            if not isinstance(val, str) or val not in allowed:
                errors.append(f"{key} 必须是以下之一: {', '.join(allowed)}")
                continue
            cleaned[key] = val
        elif key in _INT_RANGES:
            lo, hi = _INT_RANGES[key]
            if isinstance(val, bool) or not isinstance(val, int):
                errors.append(f"{key} 必须是 {lo}–{hi} 之间的整数")
                continue
            if val < lo or val > hi:
                errors.append(f"{key} 超出范围 ({lo}–{hi}): {val}")
                continue
            cleaned[key] = val
        elif key in _BOOL_FIELDS:
            if not isinstance(val, bool):
                errors.append(f"{key} 必须是布尔值 (true/false)")
                continue
            cleaned[key] = val
        elif key == "deliveryTestCmd":
            if not isinstance(val, str):
                errors.append("deliveryTestCmd 必须是字符串")
                continue
            cleaned[key] = val.strip()[:300]
        elif key in _LIST_FIELDS:
            if not isinstance(val, list) or any(not isinstance(item, str) for item in val):
                errors.append(f"{key} 必须是字符串数组")
                continue
            cleaned[key] = _normalize_str_list(val, [])

    return cleaned, errors


def _read_json_file(path: Path) -> dict[str, Any]:
    """安全读取本地 JSON 文件，损坏或不存在时返回空字典。"""
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """以临时文件 + 0600 权限 + 原子替换写入本地 JSON，防止并发损坏。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, path)


def load_config(
    workspace_paths: list[str] | None = None,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """加载合并配置：默认配置 <- 用户全局配置 <- 工作区项目覆写(.agents/agy-pilot.json)。"""
    resolved_dir = resolve_data_dir(data_dir)
    merged = copy.deepcopy(DEFAULT_CONFIG)

    global_raw = _read_json_file(resolved_dir / "config.json")
    merged.update({k: v for k, v in global_raw.items() if k in DEFAULT_CONFIG})

    if workspace_paths:
        for ws in workspace_paths:
            if not ws:
                continue
            ws_cfg_path = Path(ws).expanduser() / ".agents" / "agy-pilot.json"
            ws_raw = _read_json_file(ws_cfg_path)
            if not ws_raw:
                continue
            # 工作区白名单与全局白名单做并集，防止团队配置误覆盖个人放行或丢失规则
            if isinstance(ws_raw.get("sensitivePathAllowlist"), list):
                combined_allow = list(merged.get("sensitivePathAllowlist", [])) + list(
                    ws_raw["sensitivePathAllowlist"]
                )
                ws_raw = dict(ws_raw)
                ws_raw["sensitivePathAllowlist"] = combined_allow
            merged.update({k: v for k, v in ws_raw.items() if k in DEFAULT_CONFIG})

    return normalize_config(merged)


def save_config(patch: dict[str, Any], data_dir: str | Path | None = None) -> dict[str, Any]:
    """合并补丁并加锁原子保存到 $PLUGIN_DATA/config.json。"""
    resolved_dir = resolve_data_dir(data_dir)
    cfg_path = resolved_dir / "config.json"
    lock_path = resolved_dir / ".config.lock"
    with file_lock(lock_path):
        current = _read_json_file(cfg_path)
        if not isinstance(patch, dict):
            return normalize_config(current)

        updated = dict(current)
        for key, val in patch.items():
            if key in DEFAULT_CONFIG:
                updated[key] = val

        normalized = normalize_config(updated)
        atomic_write_json(cfg_path, normalized)
        return normalized


def reset_sensitive_patterns(data_dir: str | Path | None = None) -> dict[str, Any]:
    """将敏感路径匹配规则恢复为出厂默认列表。"""
    return save_config(
        {"sensitivePathPatterns": list(DEFAULT_SENSITIVE_PATTERNS)},
        data_dir=data_dir,
    )
