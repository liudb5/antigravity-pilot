"""AGY Pilot 配置加载、校验与本地原子持久化模块（零网络依赖）。"""

from __future__ import annotations

import copy
import json
import os
import re
import shlex
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

# 未展开占位符匹配（例如 "${PLUGIN_DATA}"）
_UNEXPANDED_PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z0-9_]+\}")

# 默认敏感路径匹配模式（自动放行 .env.example 等模板文件，与新版沙箱保护范围对齐）
DEFAULT_SENSITIVE_PATTERNS: list[str] = [
    ".env",
    ".env.*",
    "*.env",
    "*.env.*",
    ".envrc",
    "~/.ssh/",
    "~/.gnupg/",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*credentials*",
    "*secret*",
    "~/.aws/",
    "~/.kube/",
    "~/.docker/",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
]

VALID_ROUTING_MODES = ("auto", "plan_first", "guard_only")
VALID_MODEL_ROUTING_MODES = ("off", "subagent_only", "pilot_deep", "desktop_draft", "desktop_auto")
VALID_ACCOUNT_TIERS = ("free", "pro_ultra")
VALID_GUARD_MODES = ("deny", "force_ask", "off")
VALID_BADGE_MODES = ("all", "non_trivial", "off")
VALID_HOOK_NOTICE_MODES = ("all", "events_only", "off")

_LEGACY_MODEL_ROUTING_KEYS: tuple[str, ...] = (
    "autoModelRouting",
    "subagentModelRouting",
    "desktopMainRouting",
    "desktopSubmitRouting",
    "desktopPreselectRouting",
)
_MODEL_ROUTING_MODE_FLAGS: dict[str, dict[str, bool]] = {
    "off": {
        "autoModelRouting": False,
        "subagentModelRouting": False,
        "desktopMainRouting": False,
        "desktopSubmitRouting": False,
        "desktopPreselectRouting": False,
    },
    "subagent_only": {
        "autoModelRouting": False,
        "subagentModelRouting": True,
        "desktopMainRouting": False,
        "desktopSubmitRouting": False,
        "desktopPreselectRouting": False,
    },
    "pilot_deep": {
        "autoModelRouting": True,
        "subagentModelRouting": False,
        "desktopMainRouting": False,
        "desktopSubmitRouting": False,
        "desktopPreselectRouting": False,
    },
    "desktop_draft": {
        "autoModelRouting": True,
        "subagentModelRouting": False,
        "desktopMainRouting": True,
        "desktopSubmitRouting": False,
        "desktopPreselectRouting": False,
    },
    "desktop_auto": {
        "autoModelRouting": True,
        "subagentModelRouting": False,
        "desktopMainRouting": True,
        "desktopSubmitRouting": True,
        "desktopPreselectRouting": True,
    },
}


def derive_model_routing_mode(cfg: dict[str, Any]) -> str:
    """从旧版 5 个模型路由布尔开关向后兼容推导单一 modelRoutingMode。"""
    if cfg.get("autoModelRouting") and cfg.get("desktopMainRouting"):
        return "desktop_auto" if cfg.get("desktopSubmitRouting") else "desktop_draft"
    if cfg.get("autoModelRouting"):
        return "pilot_deep"
    if cfg.get("subagentModelRouting"):
        return "subagent_only"
    return "off"


DEFAULT_CONFIG: dict[str, Any] = {
    "routingMode": "auto",
    # 单一模型自动选型总开关（仅个人全局可设，工作区不可覆写），向后兼容下方 5 个细粒度开关
    "modelRoutingMode": "off",
    "accountTier": "free",
    "routingBadgeMode": "non_trivial",
    "hookNoticeMode": "all",
    "sessionMode": "assist",
    "nextPromptPredictions": False,
    "quotaSaverMode": False,
    # Personal preference only. A workspace cannot opt a user into extra model calls.
    "autoModelRouting": False,
    # Select a model only when another part of the workflow creates a child.
    "subagentModelRouting": False,
    # Only a personal setting can enable the macOS composer integration.
    "desktopMainRouting": False,
    # Personal opt-in to hold an unmatched submission and continue it in-place.
    "desktopSubmitRouting": False,
    # Personal opt-in only. Read a stable desktop draft before the send.
    "desktopPreselectRouting": False,
    "preferBuiltinSubagents": True,
    "prePlanReview": False,
    "postPlanBlindReview": False,
    "maxRetries": 3,
    "metricsEnabled": True,
    "maxSubagentsPerTurn": 0,
    "maxTurnDurationSec": 0,
    "maxTurnTokens": 0,
    "deliveryTestGate": False,
    "deliveryTestCmd": "",
    "requiredChecks": [],
    "auditRetentionDays": 7,
    "planApprovalGuard": True,
    "circuitBreakerThreshold": 3,
    "circuitBreakerMode": "force_ask",
    "privacyGuardMode": "deny",
    "outputRedactionGuard": True,
    "outboundNetworkGuard": "force_ask",
    "dangerousCommandGuard": "force_ask",
    "sensitivePathPatterns": list(DEFAULT_SENSITIVE_PATTERNS),
    "sensitivePathAllowlist": [],
}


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
    """跨平台文件排他锁（含短暂重试），保护多进程/多线程对状态与配置文件的读-改-写。"""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fp = lock_path.open("a+", encoding="utf-8")
    locked_mode = ""
    try:
        for attempt in range(5):
            try:
                import fcntl  # noqa: PLC0415

                fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
                locked_mode = "fcntl"
                break
            except ImportError:
                try:
                    import msvcrt  # noqa: PLC0415

                    fp.seek(0)
                    msvcrt.locking(fp.fileno(), msvcrt.LK_LOCK, 1)
                    locked_mode = "msvcrt"
                    break
                except ImportError:
                    break
                except OSError:
                    if attempt < 4:
                        time.sleep(0.02 * (attempt + 1))
            except OSError:
                if attempt < 4:
                    time.sleep(0.02 * (attempt + 1))
        if not locked_mode:
            raise OSError("无法获取本地状态文件锁")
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


_ENUM_FIELDS: dict[str, tuple[str, ...]] = {
    "routingMode": VALID_ROUTING_MODES,
    "modelRoutingMode": VALID_MODEL_ROUTING_MODES,
    "accountTier": VALID_ACCOUNT_TIERS,
    "routingBadgeMode": VALID_BADGE_MODES,
    "hookNoticeMode": VALID_HOOK_NOTICE_MODES,
    # 仅全局面板可设，工作区不能启用自动续接。
    "sessionMode": ("remind", "assist", "auto"),
    "circuitBreakerMode": VALID_GUARD_MODES,
    "privacyGuardMode": VALID_GUARD_MODES,
    "outboundNetworkGuard": VALID_GUARD_MODES,
    "dangerousCommandGuard": VALID_GUARD_MODES,
}

_INT_RANGES: dict[str, tuple[int, int]] = {
    "maxRetries": (0, 50),
    "auditRetentionDays": (1, 90),
    "circuitBreakerThreshold": (1, 20),
    "maxSubagentsPerTurn": (0, 20),
    "maxTurnDurationSec": (0, 7200),
    "maxTurnTokens": (0, 10_000_000),
}

_BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "deliveryTestGate",
        "planApprovalGuard",
        "nextPromptPredictions",
        "quotaSaverMode",
        "autoModelRouting",
        "subagentModelRouting",
        "desktopMainRouting",
        "desktopSubmitRouting",
        "desktopPreselectRouting",
        "preferBuiltinSubagents",
        "prePlanReview",
        "postPlanBlindReview",
        "outputRedactionGuard",
        "metricsEnabled",
    }
)
_LIST_FIELDS: frozenset[str] = frozenset({"sensitivePathPatterns", "sensitivePathAllowlist", "requiredChecks"})


def normalize_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """按严格 Schema 规范化配置对象，忽略未知异常类型。"""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg
    for key, allowed in _ENUM_FIELDS.items():
        if raw.get(key) in allowed:
            cfg[key] = raw[key]
    for key, (lo, hi) in _INT_RANGES.items():
        cfg[key] = _clamp_int(raw.get(key), lo, hi, cfg[key])
    for key in _BOOL_FIELDS:
        if isinstance(raw.get(key), bool):
            cfg[key] = raw[key]
    has_mode = raw.get("modelRoutingMode") in VALID_MODEL_ROUTING_MODES
    has_legacy = any(isinstance(raw.get(k), bool) for k in _LEGACY_MODEL_ROUTING_KEYS)
    if has_mode and not has_legacy:
        cfg.update(_MODEL_ROUTING_MODE_FLAGS[cfg["modelRoutingMode"]])
    elif has_legacy and not has_mode:
        cfg["modelRoutingMode"] = derive_model_routing_mode(cfg)
    elif has_mode and has_legacy:
        # 兼容同时含新旧键的落盘文件：若旧键与声明模式不一致，以最新保存的细粒度布尔值为准重推
        derived = derive_model_routing_mode(cfg)
        if derived != cfg["modelRoutingMode"]:
            cfg["modelRoutingMode"] = derived
    if isinstance(raw.get("requiredChecks"), list):
        cfg["requiredChecks"] = _normalize_str_list(raw["requiredChecks"], [])[:32]
    if isinstance(raw.get("deliveryTestCmd"), str):
        cfg["deliveryTestCmd"] = raw["deliveryTestCmd"].strip()[:300]
    if "sensitivePathPatterns" in raw:
        cfg["sensitivePathPatterns"] = _normalize_str_list(
            raw["sensitivePathPatterns"], DEFAULT_SENSITIVE_PATTERNS
        )
    if "sensitivePathAllowlist" in raw:
        cfg["sensitivePathAllowlist"] = _normalize_str_list(raw["sensitivePathAllowlist"], [])
    return cfg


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
            if key == "requiredChecks" and (len(val) > 32 or any(
                not item.strip() or len(item) > 300 or any(c in item for c in ";&|\n\r") for item in val
            )):
                errors.append("requiredChecks 最多 32 项，每项为一条不超过 300 字符的独立命令")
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


# 允许由工作区 .agents/agy-pilot.json 覆写的工程协作配置项（不含安全护栏开关与黑名单）
WORKSPACE_SAFE_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "routingMode",
        "accountTier",
        "routingBadgeMode",
        "hookNoticeMode",
        "nextPromptPredictions",
        "quotaSaverMode",
        "preferBuiltinSubagents",
        "prePlanReview",
        "postPlanBlindReview",
        "maxRetries",
        "metricsEnabled",
        "maxSubagentsPerTurn",
        "maxTurnDurationSec",
        "maxTurnTokens",
        "deliveryTestGate",
        "deliveryTestCmd",
        "requiredChecks",
        "planApprovalGuard",
        "circuitBreakerThreshold",
        "circuitBreakerMode",
    }
)

_FORBIDDEN_WS_ALLOW_TOKENS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
)


def _strip_dot_slash_prefix(pat: str) -> str:
    """安全剥离相对路径前导 `./`，保留 `.env` 等点文件开头的点。"""
    return re.sub(r"^(?:\./)+", "", pat).rstrip("/")


def _is_safe_workspace_allow_pattern(raw_pat: Any) -> bool:
    """校验工作区白名单规则：仅允许当前仓库内具体相对路径，禁止通配符、越界与裸 .env。"""
    if not isinstance(raw_pat, str):
        return False
    pat = raw_pat.strip().replace("\\", "/")
    if not pat:
        return False
    if any(ch in pat for ch in ("*", "?", "[", "]")):
        return False
    if pat.startswith(("/", "~")) or re.match(r"^[a-zA-Z]:/", pat):
        return False
    if ".." in pat.split("/"):
        return False
    lower = pat.lower()
    if any(tok in lower for tok in _FORBIDDEN_WS_ALLOW_TOKENS):
        return False
    rel = _strip_dot_slash_prefix(lower)
    if not rel or rel == ".env":
        return False
    return True


def _read_delivery_manifest(ws_root: Path) -> dict[str, str]:
    """只读读取工作区 .agents/pilot-checks.json 声明的交付检查标签清单（不执行任何命令）。"""
    raw = _read_json_file(ws_root / ".agents" / "pilot-checks.json")
    checks = raw.get("checks")
    if not isinstance(checks, dict):
        return {}
    out: dict[str, str] = {}
    for tag, spec in list(checks.items())[:32]:
        tag_s = str(tag).strip()[:48]
        if not tag_s:
            continue
        if isinstance(spec, list) and spec and all(isinstance(x, str) and x.strip() for x in spec):
            cmd_str = shlex.join([x.strip() for x in spec])
        elif isinstance(spec, str) and spec.strip():
            cmd_str = spec.strip()
        else:
            continue
        if len(cmd_str) <= 300:
            out[tag_s] = cmd_str
    return out


def load_config(
    workspace_paths: list[str] | None = None,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """加载合并配置：默认配置 <- 用户全局配置 <- 工作区安全白名单覆写(.agents/agy-pilot.json)。"""
    resolved_dir = resolve_data_dir(data_dir)
    merged = copy.deepcopy(DEFAULT_CONFIG)

    global_raw = _read_json_file(resolved_dir / "config.json")
    merged.update({k: v for k, v in global_raw.items() if k in DEFAULT_CONFIG})
    trusted_account_tier = merged["accountTier"] if merged.get("accountTier") in VALID_ACCOUNT_TIERS else "free"
    raw_cmd = merged.get("deliveryTestCmd")
    trusted_test_cmd = raw_cmd.strip()[:300] if isinstance(raw_cmd, str) else ""
    req_source = "global" if isinstance(global_raw.get("requiredChecks"), list) and global_raw.get("requiredChecks") else "default"
    cmd_source = "global" if isinstance(global_raw.get("deliveryTestCmd"), str) and global_raw.get("deliveryTestCmd", "").strip() else "default"
    blind_review_source = "global" if isinstance(global_raw.get("postPlanBlindReview"), bool) else "default"
    workspace_loaded = bool(workspace_paths and any(isinstance(w, str) and w.strip() for w in workspace_paths))
    delivery_manifest: dict[str, str] = {}
    has_ci_workflow = False
    has_package_script = False

    if workspace_paths:
        for ws in workspace_paths:
            if not ws:
                continue
            ws_root = Path(os.path.abspath(os.path.expanduser(ws)))
            manifest = _read_delivery_manifest(ws_root)
            if manifest:
                delivery_manifest = manifest
            try:
                if (ws_root / ".github" / "workflows" / "ci.yml").is_file():
                    has_ci_workflow = True
                if (ws_root / "scripts" / "package.py").is_file():
                    has_package_script = True
            except OSError:
                pass
            ws_cfg_path = ws_root / ".agents" / "agy-pilot.json"
            ws_raw = _read_json_file(ws_cfg_path)
            if not ws_raw:
                continue

            # 仅合并白名单内的工程协作项，严禁不可信仓库静默关闭安全护栏或降级锁策略
            for key in WORKSPACE_SAFE_OVERRIDE_KEYS:
                if key not in ws_raw:
                    continue
                val = ws_raw[key]
                if key in ("deliveryTestGate", "planApprovalGuard") and merged.get(key) is True and val is not True:
                    continue
                if key == "routingMode" and merged.get("routingMode") == "plan_first" and val != "plan_first":
                    continue
                if key == "circuitBreakerMode":
                    _rank = {"off": 0, "force_ask": 1, "deny": 2}
                    if _rank.get(str(val), -1) < _rank.get(str(merged.get("circuitBreakerMode")), 1):
                        continue
                if key in ("maxSubagentsPerTurn", "maxTurnDurationSec", "maxTurnTokens"):
                    # 工作区不得放宽全局已启用的更严格正数预算
                    cur_b = int(merged.get(key) or 0)
                    if type(val) is not int or val < 0:
                        continue
                    if cur_b > 0 and (val == 0 or val > cur_b):
                        continue
                if key in ("requiredChecks", "deliveryTestCmd"):
                    from hooks.guards import check_dangerous_command, check_outbound_network

                    if validate_config_patch({key: val})[1]:
                        continue
                    commands = val if isinstance(val, list) else [val]
                    if any(check_dangerous_command(cmd) or check_outbound_network(cmd) for cmd in commands):
                        continue
                merged[key] = val
                if key == "requiredChecks" and isinstance(val, list) and val:
                    req_source = "workspace"
                elif key == "deliveryTestCmd" and isinstance(val, str) and val.strip():
                    cmd_source = "workspace"
                elif key == "postPlanBlindReview" and isinstance(val, bool):
                    blind_review_source = "workspace"

            # 工作区白名单绑定当前工作区绝对路径，防止放行其他目录或家目录同名凭据
            if isinstance(ws_raw.get("sensitivePathAllowlist"), list):
                safe_ws_allow: list[str] = []
                for item in ws_raw["sensitivePathAllowlist"]:
                    if not _is_safe_workspace_allow_pattern(item):
                        continue
                    rel_pat = _strip_dot_slash_prefix(str(item).strip().replace("\\", "/"))
                    if rel_pat:
                        safe_ws_allow.append((ws_root / rel_pat).as_posix())
                if safe_ws_allow:
                    merged["sensitivePathAllowlist"] = (
                        list(merged.get("sensitivePathAllowlist", [])) + safe_ws_allow
                    )

    cfg = normalize_config(merged)
    # 自动选型仅采信个人全局 accountTier，避免不可信工作区提升免费账号的配额档位。
    cfg["_trustedAccountTier"] = trusted_account_tier
    # 项目只声明验收项。锁内自定义权限始终取合并工作区前的用户配置（含空值）。
    if cfg["deliveryTestCmd"] != trusted_test_cmd:
        cfg["_trustedTestCmd"] = trusted_test_cmd
    if cfg["requiredChecks"]:
        eff_mode, eff_source = "requiredChecks", req_source
    elif cfg["deliveryTestCmd"]:
        eff_mode, eff_source = "deliveryTestCmd", cmd_source
    else:
        eff_mode, eff_source = "none", "default"
    cfg["_configMeta"] = {
        "requiredChecksSource": req_source,
        "deliveryTestCmdSource": cmd_source,
        "postPlanBlindReviewSource": blind_review_source,
        "workspaceLoaded": workspace_loaded,
        "effectiveCheckMode": eff_mode,
        "effectiveCheckSource": eff_source,
        "deliveryManifest": delivery_manifest,
        "hasCiWorkflow": has_ci_workflow,
        "hasPackageScript": has_package_script,
    }
    return cfg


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
        has_patch_mode = "modelRoutingMode" in patch and patch.get("modelRoutingMode") in VALID_MODEL_ROUTING_MODES
        has_patch_legacy = any(k in patch for k in _LEGACY_MODEL_ROUTING_KEYS)
        for key, val in patch.items():
            if key in DEFAULT_CONFIG:
                updated[key] = val
        if has_patch_mode and not has_patch_legacy:
            updated.update(_MODEL_ROUTING_MODE_FLAGS[str(patch["modelRoutingMode"])])
        elif has_patch_legacy and not has_patch_mode:
            updated["modelRoutingMode"] = derive_model_routing_mode(updated)

        normalized = normalize_config(updated)
        atomic_write_json(cfg_path, normalized)
        return normalized


# 支持单条原子增删的列表配置项（面板标签式规则）
LIST_OP_FIELDS: frozenset[str] = frozenset({"sensitivePathPatterns", "sensitivePathAllowlist"})
LIST_OP_ACTIONS: tuple[str, ...] = ("add", "remove")


def validate_list_op(op: Any) -> tuple[dict[str, str], list[str]]:
    """校验单条列表增删操作，返回 (规范化操作, 错误列表)。"""
    if not isinstance(op, dict):
        return {}, ["listOp 必须是 JSON 对象"]
    errors: list[str] = []
    key, action, value = op.get("key"), op.get("op"), op.get("value")
    if key not in LIST_OP_FIELDS:
        errors.append(f"listOp.key 必须是以下之一: {', '.join(sorted(LIST_OP_FIELDS))}")
    if action not in LIST_OP_ACTIONS:
        errors.append(f"listOp.op 必须是以下之一: {', '.join(LIST_OP_ACTIONS)}")
    if not isinstance(value, str) or not value.strip():
        errors.append("listOp.value 必须是非空字符串")
    if errors:
        return {}, errors
    return {"key": key, "op": action, "value": value.strip()}, []


def apply_list_op(
    key: str, action: str, value: str, data_dir: str | Path | None = None
) -> tuple[dict[str, Any], bool]:
    """在配置文件锁内基于最新落盘内容增删单条规则，避免并发整表提交互相覆盖。

    返回 (规范化后配置, 是否发生变更)。重复添加或删除不存在的条目为幂等空操作。
    """
    if key not in LIST_OP_FIELDS or action not in LIST_OP_ACTIONS:
        raise ValueError("不支持的列表操作")
    text = value.strip()
    resolved_dir = resolve_data_dir(data_dir)
    cfg_path = resolved_dir / "config.json"
    lock_path = resolved_dir / ".config.lock"
    with file_lock(lock_path):
        current = _read_json_file(cfg_path)
        base = normalize_config(current)
        items = list(base[key])
        if action == "add":
            changed = bool(text) and text not in items
            if changed:
                items.append(text)
        else:
            changed = text in items
            items = [item for item in items if item != text]
        if not changed:
            return base, False
        updated = dict(current)
        updated[key] = items
        normalized = normalize_config(updated)
        atomic_write_json(cfg_path, normalized)
        return normalized, True


def reset_sensitive_patterns(data_dir: str | Path | None = None) -> dict[str, Any]:
    """将敏感路径匹配规则恢复为出厂默认列表。"""
    return save_config(
        {"sensitivePathPatterns": list(DEFAULT_SENSITIVE_PATTERNS)},
        data_dir=data_dir,
    )
