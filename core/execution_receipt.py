"""AGY Pilot 证据身份、独立执行记录、三态回执与防重复派发恢复模块（纯标准库，零外联）。

设计原则：
1. 相同版本号（如 1.4.1）的不同构建必须凭 buildDigest / runtimeIdentity 严格区分。
2. 每次执行保留独立记录，绑定真实有界证据（项目、父会话、计划、修订、工作树、运行时身份、
   命令及参数、真实输入/依赖/测试/夹具摘要、策略、真实完整用例集合、跳过数、结果和日志摘要）。
3. 严禁占位伪造：缺失或截断的证据必须保持 unknown / queryOnly=True / reusable=False。
4. 复用建议仅并行计算，暂不跳过任何检查（skipEnforced 恒为 False）。
5. 严格区分三态：not_received（尚未收到）、reconciled_with_issue（已核销但有问题）、certified（通过认证）。
6. 因等待超限停止执行（waitExhausted / budget_exceeded）绝不能写成交付通过。
7. 重启或额度恢复时，活跃执行等待现有任务，中断/未知先补查，冲突待人工解决，严禁重复派发。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any

from core.redaction import command_label, fingerprint, redact
from core.worktree import compact_snapshot

RECEIPT_STATES: tuple[str, ...] = ("not_received", "reconciled_with_issue", "certified")

WAIT_LIMIT_STOP_REASONS: frozenset[str] = frozenset(
    {
        "duration_budget_exceeded",
        "token_budget_exceeded",
        "preflight_budget_exhausted",
        "wait_limit_exceeded",
        "max_retries_reached",
    }
)

MAX_LOG_EVIDENCE_BYTES = 256 * 1024
MAX_ARTIFACT_FILES = 256
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024

# 独立执行记录必需的关键字段（缺任一项视为仅供查询的旧记录）
REQUIRED_RECEIPT_FIELDS: tuple[str, ...] = (
    "project",
    "parentSession",
    "planId",
    "revision",
    "worktree",
    "packageDigest",
    "runtimeIdentity",
    "command",
    "commandArgsDigest",
    "inputsDigest",
    "dependenciesDigest",
    "testsDigest",
    "fixturesDigest",
    "envVersion",
    "policyDigest",
    "testCases",
    "skippedCount",
    "result",
    "logDigest",
)

_BUILD_FIXED_FILES: tuple[str, ...] = (
    "plugin.json",
    "hooks.json",
    "mcp_config.json",
    "mcp/server.py",
    "mcp/panel/panel.html",
    "scripts/pilot_cli.py",
    "rules/AGENTS.md",
    "CHANGELOG.md",
    "LICENSE",
    "README.md",
    "README.en.md",
    "assets/logo.svg",
)
_BUILD_GLOBS: tuple[str, ...] = (
    "core/*.py", "hooks/*.py", "agents/*.md", "skills/*/SKILL.md", "docs/*.md", "docs/screenshots/*.png",
)
_IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", ".pytest_cache", ".mypy_cache"}
)
_DEP_BASENAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
        "plugin.json",
        "hooks.json",
        "mcp_config.json",
    }
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_EXECUTION_RECEIPTS = 64
_MAX_DISPATCH_LEDGER = 64
_MAX_EVIDENCE_GAPS = 32
_NON_WASHABLE_GAPS: tuple[str, ...] = (
    "log_truncated",
    "transcript_replaced",
    "transcript_window_gap",
    "unofficial_name",
    "symlink_rejected",
    "not_regular_file",
    "missing_file",
    "io_error",
    "build_changed_during_run",
    "plan_changed_during_run",
)


def _merge_bounded_gaps(old_gaps: list[Any], new_gaps: list[Any]) -> list[str]:
    """去重保序有界合并非空 evidenceGaps；超上限时优先保留不可洗掉的关键缺口。"""
    merged = list(
        dict.fromkeys(
            g
            for g in (*old_gaps, *new_gaps)
            if isinstance(g, str) and g
        )
    )
    if len(merged) <= _MAX_EVIDENCE_GAPS:
        return merged
    critical = [g for g in merged if g in _NON_WASHABLE_GAPS]
    others = [g for g in merged if g not in _NON_WASHABLE_GAPS]
    return [*critical[:_MAX_EVIDENCE_GAPS], *others[: max(0, _MAX_EVIDENCE_GAPS - len(critical))]]

_MAX_CASES = 1024
_UNITTEST_HEAD_RE = re.compile(r"^(test_\w+ \([^)]+\))(?: \.\.\. (.*))?$")
_UNITTEST_STATUS_RE = re.compile(r"ok|FAIL|ERROR|skipped(?: .*)?|expected failure|unexpected success")
_UNITTEST_RAN_RE = re.compile(r"^Ran (\d{1,9}) tests? in [0-9]+(?:\.[0-9]+)?s[ \t]*$", re.MULTILINE)
_UNITTEST_FINAL_RE = re.compile(r"^(OK|FAILED)(?: \(([^)\n]*)\))?[ \t]*$", re.MULTILINE)
_UNITTEST_COUNT_RE = re.compile(r"(skipped|failures|errors|expected failures|unexpected successes)=(\d{1,9})")
_PILOT_CASES_RE = re.compile(r"^PILOT_CASES_V1\s+(\{.*\})\s*$", re.MULTILINE)
_PYTEST_CASE_RE = re.compile(r"^(\S+::test_\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE)
_PYTEST_SUMMARY_RE = re.compile(r"\b(\d+)\s+(passed|failed|skipped|error|errors)\b")


_BUILD_IDENTITY_CACHE_LOCK = threading.Lock()
_BUILD_IDENTITY_CACHE: dict[str, dict[str, Any]] = {}
_BUILD_IDENTITY_CACHE_MAX = 16
# Racy-Git 保护窗（2 秒）：仅当全部文件 mtime 严格早于计算起点 2 秒时才允许命中 stat 缓存，
# 防止同毫秒等长覆写（如单测连续写入 "v1" -> "v2"）在粗粒度文件系统时间戳下命中陈旧摘要。
_BUILD_IDENTITY_RACY_NS = 2_000_000_000


def compute_build_identity(plugin_root: Path | None = None) -> dict[str, Any]:
    """计算插件运行时产物的确定性构建身份，确保相同版本号 1.4.1 的不同构建可区分。"""
    root = plugin_root if isinstance(plugin_root, Path) else Path(__file__).resolve().parent.parent
    start_ns = time.time_ns()

    files: dict[str, tuple[Path, os.stat_result]] = {}
    for rel in _BUILD_FIXED_FILES:
        p = root / rel
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            files[rel] = (p, st)
    for pattern in _BUILD_GLOBS:
        for p in sorted(root.glob(pattern)):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                rel = p.relative_to(root).as_posix()
                files[rel] = (p, st)

    sorted_rels = sorted(files)
    try:
        cache_key = str(root.resolve())
    except (OSError, RuntimeError):
        cache_key = str(root)
    # 仅对含常规 plugin.json 且非空的插件目录启用 stat 校验缓存；异常或符号链接 plugin.json 始终实读并清理旧槽位
    can_cache = bool(sorted_rels) and ("plugin.json" in files)
    sig: tuple[tuple[str, int, int, int, int, int], ...] = ()
    max_mtime_ns = 0
    if can_cache:
        sig = tuple(
            (
                rel,
                files[rel][1].st_ino,
                files[rel][1].st_mode,
                files[rel][1].st_size,
                files[rel][1].st_mtime_ns,
                files[rel][1].st_ctime_ns,
            )
            for rel in sorted_rels
        )
        max_mtime_ns = max(files[rel][1].st_mtime_ns for rel in sorted_rels)
        with _BUILD_IDENTITY_CACHE_LOCK:
            cached = _BUILD_IDENTITY_CACHE.get(cache_key)
        if (
            cached is not None
            and cached["sig"] == sig
            and bool(cached["result"].get("buildDigest"))
            and max_mtime_ns < cached["computedAtNs"] - _BUILD_IDENTITY_RACY_NS
            and max_mtime_ns < start_ns - _BUILD_IDENTITY_RACY_NS
        ):
            return dict(cached["result"])
    elif cache_key:
        with _BUILD_IDENTITY_CACHE_LOCK:
            _BUILD_IDENTITY_CACHE.pop(cache_key, None)

    version = "0.0.0"
    try:
        pj = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
        if isinstance(pj, dict) and isinstance(pj.get("version"), str) and pj["version"].strip():
            version = pj["version"].strip()[:32]
    except (OSError, ValueError):
        pass

    hasher = hashlib.sha256()
    hasher.update(f"AGY_BUILD_V1\0{version}\0".encode("utf-8"))
    for rel in sorted_rels:
        try:
            data = files[rel][0].read_bytes()
        except OSError:
            if cache_key:
                with _BUILD_IDENTITY_CACHE_LOCK:
                    _BUILD_IDENTITY_CACHE.pop(cache_key, None)
            return {"version": version, "buildDigest": "", "fileCount": 0}
        hasher.update(f"{rel}\0{len(data)}\0".encode("utf-8"))
        hasher.update(hashlib.sha256(data).hexdigest().encode("ascii"))
        hasher.update(b"\n")
    result = {
        "version": version,
        "buildDigest": hasher.hexdigest(),
        "fileCount": len(sorted_rels),
    }
    if can_cache and result["buildDigest"]:
        with _BUILD_IDENTITY_CACHE_LOCK:
            if len(_BUILD_IDENTITY_CACHE) >= _BUILD_IDENTITY_CACHE_MAX and cache_key not in _BUILD_IDENTITY_CACHE:
                _BUILD_IDENTITY_CACHE.pop(next(iter(_BUILD_IDENTITY_CACHE)))
            _BUILD_IDENTITY_CACHE[cache_key] = {
                "sig": sig,
                "computedAtNs": start_ns,
                "result": dict(result),
            }
    return result


def compute_env_identity() -> dict[str, str]:
    """提取脱敏的解释器与平台版本信息（不含主机名、用户名或绝对路径）。"""
    import platform  # noqa: PLC0415

    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "platform": str(platform.system() or "").lower()[:24],
        "machine": str(platform.machine() or "").lower()[:24],
    }


def compute_runtime_identity(
    plugin_root: Path | None = None,
    *,
    build_identity: dict[str, Any] | None = None,
    env_version: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构造完整脱敏运行时身份（构建摘要 + 解释器摘要 + 平台 + 安装根指纹）。"""
    root = plugin_root if isinstance(plugin_root, Path) else Path(__file__).resolve().parent.parent
    bi = build_identity if isinstance(build_identity, dict) else compute_build_identity(root)
    env = env_version if isinstance(env_version, dict) else compute_env_identity()
    exec_digest = hashlib.sha256(str(sys.executable or "").encode("utf-8")).hexdigest()[:16]
    root_digest = hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()[:16]
    out: dict[str, Any] = {
        "version": str(bi.get("version") or "")[:32],
        "buildDigest": str(bi.get("buildDigest") or "").lower()[:64],
        "python": str(env.get("python") or "")[:24],
        "pythonExecDigest": exec_digest,
        "platform": str(env.get("platform") or "")[:24],
        "machine": str(env.get("machine") or "")[:24],
        "pluginRootDigest": root_digest,
    }
    if type(bi.get("fileCount")) is int and bi["fileCount"] >= 0:
        out["fileCount"] = bi["fileCount"]
    return out


def compute_policy_digest(config: dict[str, Any] | None) -> str:
    """计算影响验收门禁与执行策略的脱敏摘要。"""
    cfg = config if isinstance(config, dict) else {}
    keys = (
        "deliveryTestGate",
        "deliveryTestCmd",
        "requiredChecks",
        "postPlanBlindReview",
        "prePlanReview",
        "planApprovalGuard",
        "circuitBreakerMode",
        "circuitBreakerThreshold",
        "maxRetries",
        "routingMode",
    )
    material = json.dumps({k: cfg.get(k) for k in keys}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _hash_file_list_bounded(
    root: Path,
    rel_paths: list[str],
    *,
    tag: str,
    max_files: int,
    max_bytes: int,
) -> tuple[str, str]:
    """对真实普通文件集合执行有界 SHA-256（拒绝符号链接），返回 (hex64, gap_code)。"""
    if not rel_paths:
        return "", ""
    ordered = sorted(dict.fromkeys(rel_paths))
    if len(ordered) > max_files:
        return "", f"{tag}_truncated"
    hasher = hashlib.sha256()
    hasher.update(f"AGY_{tag.upper()}_V1\0".encode("utf-8"))
    total = 0
    for rel in ordered:
        p = root / rel
        try:
            lst = os.lstat(p)
            if not stat.S_ISREG(lst.st_mode):
                return "", f"{tag}_unreadable"
            if lst.st_size + total > max_bytes:
                return "", f"{tag}_truncated"
            data = p.read_bytes()
        except OSError:
            return "", f"{tag}_unreadable"
        total += len(data)
        if total > max_bytes:
            return "", f"{tag}_truncated"
        hasher.update(f"{rel}\0{len(data)}\0".encode("utf-8"))
        hasher.update(hashlib.sha256(data).hexdigest().encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest(), ""


def compute_workspace_artifact_digests(
    workspace_dir: str | Path | None,
    *,
    max_files: int = MAX_ARTIFACT_FILES,
    max_bytes: int = MAX_ARTIFACT_BYTES,
) -> dict[str, Any]:
    """有界扫描真实工作区依赖清单、测试文件与夹具/评估样本，绝不用标签或修订号伪造摘要。"""
    gaps: list[str] = []
    if not workspace_dir:
        return {
            "dependenciesDigest": "",
            "testsDigest": "",
            "fixturesDigest": "",
            "evidenceGaps": ["missing_workspace"],
        }
    try:
        root = Path(str(workspace_dir)).expanduser().resolve()
        if not root.is_dir():
            return {
                "dependenciesDigest": "",
                "testsDigest": "",
                "fixturesDigest": "",
                "evidenceGaps": ["missing_workspace"],
            }
    except OSError:
        return {
            "dependenciesDigest": "",
            "testsDigest": "",
            "fixturesDigest": "",
            "evidenceGaps": ["workspace_unreadable"],
        }

    from hooks.guards import is_sensitive_path  # noqa: PLC0415
    from core.worktree import _load_manifest_declared_inputs  # noqa: PLC0415

    dep_rels: list[str] = []
    test_rels: list[str] = []
    fixture_rels: list[str] = []
    walk_truncated = False

    def _classify_rel(rel: str) -> None:
        parts = rel.split("/")
        low_name = parts[-1].lower()
        if low_name in _DEP_BASENAMES or (low_name.startswith("requirements") and low_name.endswith(".txt")):
            dep_rels.append(rel)
        if (
            (parts[0] == "tests" and low_name.endswith(".py") and (low_name.startswith("test_") or low_name.endswith("_test.py")))
            or (len(parts) == 1 and (low_name.startswith("test_") or low_name.endswith("_test.py")) and low_name.endswith(".py"))
            or (parts[0] == "ui-src" and low_name.startswith("test-") and low_name.endswith(".mjs"))
        ):
            test_rels.append(rel)
        if (
            parts[0] in ("fixtures", "evals")
            or (len(parts) >= 2 and parts[0] == "tests" and parts[1] == "fixtures")
            or rel == ".agents/pilot-checks.json"
        ):
            fixture_rels.append(rel)

    # 存在 .agents/pilot-checks.json（或损坏/符号链接 manifest）时严禁盲目 os.walk 读取未声明文件
    agents_dir = root / ".agents"
    manifest_path = agents_dir / "pilot-checks.json"
    has_manifest_entry = False
    try:
        has_manifest_entry = os.path.lexists(agents_dir) and (
            os.path.islink(agents_dir) or os.path.lexists(manifest_path)
        )
    except OSError:
        has_manifest_entry = True

    if has_manifest_entry:
        ok_manifest, m_rels, _, invalid_declared = _load_manifest_declared_inputs(root)
        if not ok_manifest or invalid_declared:
            return {
                "dependenciesDigest": "",
                "testsDigest": "",
                "fixturesDigest": "",
                "evidenceGaps": ["manifest_unverifiable"],
            }
        if m_rels:
            for rel in sorted(m_rels):
                if not is_sensitive_path(rel, {}):
                    _classify_rel(rel)
        else:
            # 存在 manifest 但未声明 files 集合：保持 query-only，不扩大盲扫
            return {
                "dependenciesDigest": "",
                "testsDigest": "",
                "fixturesDigest": "",
                "evidenceGaps": ["manifest_no_declared_files"],
            }
    else:
        walk_count = 0
        for cur_dir, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS and not (Path(cur_dir) / d).is_symlink())
            for fname in sorted(filenames):
                walk_count += 1
                if walk_count > max_files * 8:
                    walk_truncated = True
                    break
                full = Path(cur_dir) / fname
                try:
                    rel = full.relative_to(root).as_posix()
                except ValueError:
                    continue
                if is_sensitive_path(rel, {}):
                    continue
                _classify_rel(rel)
            if walk_truncated:
                break

    if walk_truncated:
        gaps.append("workspace_scan_truncated")

    dep_d, dep_gap = _hash_file_list_bounded(root, dep_rels, tag="dependencies", max_files=max_files, max_bytes=max_bytes)
    test_d, test_gap = _hash_file_list_bounded(root, test_rels, tag="tests", max_files=max_files, max_bytes=max_bytes)
    fx_d, fx_gap = _hash_file_list_bounded(root, fixture_rels, tag="fixtures", max_files=max_files, max_bytes=max_bytes)
    for g in (dep_gap, test_gap, fx_gap):
        if g:
            gaps.append(g)
    if not dep_d and not dep_gap:
        gaps.append("missing_dependencies_digest")
    if not test_d and not test_gap:
        gaps.append("missing_tests_digest")
    if not fx_d and not fx_gap:
        gaps.append("missing_fixtures_digest")
    return {
        "dependenciesDigest": dep_d,
        "testsDigest": test_d,
        "fixturesDigest": fx_d,
        "evidenceGaps": list(dict.fromkeys(gaps)),
    }


def extract_raw_output_from_payload(payload: dict[str, Any] | None) -> str:
    """从宿主 PostToolUse 载荷中提取真实命令输出文本（绝不回退为 cmd_text）。"""
    if not isinstance(payload, dict):
        return ""
    for key in ("output", "stdout", "result", "toolResult", "response"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val
        if isinstance(val, dict):
            parts = [str(val.get(k)) for k in ("stdout", "stderr", "output", "content", "text") if isinstance(val.get(k), str) and val.get(k)]
            if parts:
                return "\n".join(parts)
    stderr_val = payload.get("stderr")
    if isinstance(stderr_val, str) and stderr_val.strip():
        return stderr_val
    return ""


def _bounded_cases(cases: Any) -> tuple[list[str], bool]:
    """超界、非法或重复用例一律不完整。长标识保留可读前缀和全名摘要，写入与重载幂等。"""
    if not isinstance(cases, list) or not cases:
        return [], False
    cleaned = []
    for case in cases[:_MAX_CASES]:
        if not isinstance(case, str) or not case.strip():
            continue
        if len(case) > 120:
            case = case[:87] + "#" + hashlib.sha256(case.encode("utf-8", "surrogatepass")).hexdigest()[:32]
        cleaned.append(case)
    return cleaned, len(set(cleaned)) == len(cases)


def _unittest_inventory(text: str) -> tuple[list[str], bool, int | None]:
    """每个 -v 用例只认本行、下一行说明及紧邻的独立状态。终态与逐项结果必须一致。"""
    ran = list(_UNITTEST_RAN_RE.finditer(text))
    final = list(_UNITTEST_FINAL_RE.finditer(text))
    if len(ran) != 1 or len(final) != 1 or text[ran[0].end():final[0].start()].strip() or final[0].start() < ran[0].end():
        return [], False, None
    counts: dict[str, int] = {}
    details = final[0].group(2)
    if details is not None:
        for item in details.split(", "):
            match = _UNITTEST_COUNT_RE.fullmatch(item)
            if not match or match[1] in counts:
                return [], False, None
            counts[match[1]] = int(match[2])
    labels = {"FAIL": "failures", "ERROR": "errors", "expected failure": "expected failures",
              "unexpected success": "unexpected successes", "skipped": "skipped"}
    observed = dict.fromkeys(labels.values(), 0)
    lines = text[:ran[0].start()].split("\n")
    names = []
    valid = True
    parent_failure_at = -1
    for index, line in enumerate(lines):
        head = _UNITTEST_HEAD_RE.fullmatch(line)
        if not head:
            continue
        if index != parent_failure_at:
            names.append(head[1])
        status = head[2]
        if status is None and index + 1 < len(lines) and not _UNITTEST_HEAD_RE.fullmatch(lines[index + 1]):
            index += 1
            _, sep, detail = lines[index].rpartition(" ... ")
            status = detail if sep else None
        # subTest 的失败计入终态，Ran 仍然只统计父用例。
        if status == "":
            subtests = 0
            for pos in range(index + 1, len(lines)):
                if not lines[pos].startswith("  " + head[1] + " "):
                    break
                label, sep, result = lines[pos].rpartition(" ... ")
                if not sep or not label.endswith((")", "]")) or result not in ("FAIL", "ERROR"):
                    valid = False
                    break
                observed[labels[result]] += 1
                subtests += 1
            if not subtests:
                valid = False
            elif index + subtests + 1 < len(lines):
                # 子项失败后，父用例自身也可能在紧接的一行失败。
                pos = index + subtests + 1
                if lines[pos] in (head[1] + " ... FAIL", head[1] + " ... ERROR"):
                    parent_failure_at = pos
            continue
        # 打包脚本可在状态前打印一行 Verified 信息。
        if status and status.startswith("Verified ") and index + 1 < len(lines):
            status = lines[index + 1]
        if not status or not _UNITTEST_STATUS_RE.fullmatch(status):
            valid = False
        elif status != "ok":
            observed[labels["skipped" if status.startswith("skipped") else status]] += 1
    cases, intact = _bounded_cases(names)
    failed = any(observed[k] for k in ("failures", "errors", "unexpected successes"))
    complete = (valid and intact and len(names) == int(ran[0][1])
                and all(observed[k] == counts.get(k, 0) for k in observed)
                and failed == (final[0][1] == "FAILED"))
    return cases, complete, counts.get("skipped", 0)


def extract_real_execution_evidence(
    raw_output: str | bytes | None,
    *,
    max_bytes: int = MAX_LOG_EVIDENCE_BYTES,
    already_truncated: bool = False,
) -> dict[str, Any]:
    """从真实命令输出提取有界 logDigest、完整 testCases 与真实 skippedCount，严禁占位伪造。"""
    gaps: list[str] = []
    if already_truncated:
        return {
            "logDigest": "",
            "logTruncated": True,
            "testCases": [],
            "testCasesComplete": False,
            "skippedCount": None,
            "evidenceGaps": ["log_truncated", "missing_test_cases", "missing_skipped_count"],
        }
    if raw_output is None:
        return {
            "logDigest": "",
            "logTruncated": False,
            "testCases": [],
            "testCasesComplete": False,
            "skippedCount": None,
            "evidenceGaps": ["missing_log", "missing_test_cases", "missing_skipped_count"],
        }
    raw_bytes = raw_output if isinstance(raw_output, bytes) else str(raw_output).encode("utf-8", "replace")
    if not raw_bytes.strip():
        return {
            "logDigest": "",
            "logTruncated": False,
            "testCases": [],
            "testCasesComplete": False,
            "skippedCount": None,
            "evidenceGaps": ["missing_log", "missing_test_cases", "missing_skipped_count"],
        }
    if len(raw_bytes) > max_bytes:
        return {
            "logDigest": "",
            "logTruncated": True,
            "testCases": [],
            "testCasesComplete": False,
            "skippedCount": None,
            "evidenceGaps": ["log_truncated", "missing_test_cases", "missing_skipped_count"],
        }

    log_digest = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8", "replace").replace("\r\n", "\n")

    test_cases: list[str] = []
    complete = False
    skipped: int | None = None

    # 每份输出只能由一种可核对的清单提供完整性证据。
    pilot = list(_PILOT_CASES_RE.finditer(text))
    unittest_report = _UNITTEST_RAN_RE.search(text) or _UNITTEST_FINAL_RE.search(text)
    pytest_report = _PYTEST_CASE_RE.search(text)
    if len(pilot) == 1 and not unittest_report and not pytest_report:
        try:
            obj = json.loads(pilot[0].group(1))
            if isinstance(obj, dict) and type(obj.get("skipped")) is int and obj["skipped"] >= 0:
                test_cases, intact = _bounded_cases(obj.get("cases"))
                skipped = obj["skipped"]
                complete = intact and skipped <= len(test_cases)
        except ValueError:
            pass
    elif not pilot and unittest_report and not pytest_report:
        test_cases, complete, skipped = _unittest_inventory(text)
    elif not pilot and not unittest_report:
        py_matches = _PYTEST_CASE_RE.findall(text)
        sum_counts = {k: int(v) for v, k in _PYTEST_SUMMARY_RE.findall(text) if len(v) <= 9}
        if sum_counts:
            skipped = sum_counts.get("skipped", 0)
            test_cases, intact = _bounded_cases([name for name, _ in py_matches])
            complete = intact and len(py_matches) == sum(sum_counts.values())

    if re.search(r"<truncated \d+ (?:of \d+ )?(?:bytes|lines)\b[^>\n]*>", text):
        return extract_real_execution_evidence(None, already_truncated=True)
    if not complete and test_cases:
        gaps.append("incomplete_test_cases")
    if not complete and "incomplete_test_cases" not in gaps:
        gaps.append("missing_test_cases")
    if skipped is None and "missing_skipped_count" not in gaps:
        gaps.append("missing_skipped_count")

    return {
        "logDigest": log_digest,
        "logTruncated": False,
        "testCases": test_cases,
        "testCasesComplete": complete,
        "skippedCount": skipped,
        "evidenceGaps": list(dict.fromkeys(gaps)),
    }


def _sha256_text(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    data = raw if isinstance(raw, bytes) else str(raw).encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def _norm_package_digest(build_identity: dict[str, Any] | None) -> str:
    if not isinstance(build_identity, dict):
        return ""
    ver = str(build_identity.get("version") or "").strip()[:32]
    digest = str(build_identity.get("buildDigest") or "").strip().lower()[:64]
    if not digest:
        return ""
    return f"{ver}:{digest}" if ver else digest


def build_execution_receipt(
    *,
    execution_id: str,
    event_key: str,
    project: str,
    parent_session: str,
    plan_id: str,
    revision: int,
    worktree: dict[str, Any] | None,
    build_identity: dict[str, Any] | None,
    runtime_identity: dict[str, Any] | None = None,
    command: str,
    command_args: str = "",
    inputs_digest: str = "",
    dependencies_digest: str = "",
    tests_digest: str = "",
    fixtures_digest: str = "",
    env_version: dict[str, Any] | None = None,
    policy_digest: str = "",
    test_cases: list[str] | None = None,
    test_cases_complete: bool | None = None,
    skipped_count: int | None = None,
    result_status: str = "unknown",
    exit_code: int | None = None,
    log_text: str | bytes | None = None,
    log_digest: str = "",
    log_truncated: bool = False,
    evidence_gaps: list[str] | None = None,
    mid_run_input_changed: bool = False,
    wait_exhausted: bool = False,
    conflict: bool = False,
    cancelled: bool = False,
    step: int | None = None,
    seq: int | None = None,
    source: str = "hook",
) -> dict[str, Any]:
    """构造完整的独立执行记录（全脱敏，严禁占位伪造；缺口/截断自动标 queryOnly）。"""
    wt_compact = compact_snapshot(worktree) if isinstance(worktree, dict) else {}
    bi = build_identity if isinstance(build_identity, dict) else {}
    bi_clean = {
        "version": str(bi.get("version") or "")[:32],
        "buildDigest": str(bi.get("buildDigest") or "").lower()[:64],
    }
    pkg_digest = _norm_package_digest(bi_clean)
    env_clean = env_version if isinstance(env_version, dict) else compute_env_identity()
    if isinstance(runtime_identity, dict) and runtime_identity:
        rt_clean = sanitize_runtime_identity(runtime_identity)
    else:
        rt_clean = {
            "version": bi_clean["version"],
            "buildDigest": bi_clean["buildDigest"],
            "python": str(env_clean.get("python") or "")[:24],
            "pythonExecDigest": "",
            "platform": str(env_clean.get("platform") or "")[:24],
            "machine": str(env_clean.get("machine") or "")[:24],
            "pluginRootDigest": "",
        }
    clean_cases, cases_intact = _bounded_cases(test_cases)
    eff_gaps = _merge_bounded_gaps(
        [str(g)[:48] for g in (evidence_gaps or []) if isinstance(g, str) and g],
        ["log_truncated"] if log_truncated else [],
    )
    if test_cases_complete is None:
        eff_complete = bool(clean_cases) and not log_truncated and "missing_test_cases" not in eff_gaps and "incomplete_test_cases" not in eff_gaps
    else:
        eff_complete = bool(test_cases_complete) and not log_truncated
    eff_complete = eff_complete and cases_intact
    eff_log_digest = str(log_digest or "").lower()[:64] or (
        _sha256_text(log_text) if (log_text is not None and not log_truncated) else ""
    )
    eff_cmd_label = command_label(command)[:120]
    eff_args_digest = hashlib.sha256(str(command_args or "").encode("utf-8")).hexdigest()[:32]
    rec: dict[str, Any] = {
        "executionId": str(execution_id or event_key)[:64],
        "eventKey": str(event_key or "")[:64],
        "project": redact(str(project or ""))[:48],
        "parentSession": str(parent_session or "")[:80],
        "planId": str(plan_id or "")[:32],
        "revision": max(0, int(revision)) if type(revision) is int else 0,
        "worktree": wt_compact,
        "buildIdentity": bi_clean,
        "runtimeIdentity": rt_clean,
        "packageDigest": pkg_digest,
        "command": eff_cmd_label,
        "commandArgsDigest": eff_args_digest,
        "inputsDigest": str(inputs_digest or "")[:64],
        "dependenciesDigest": str(dependencies_digest or "")[:64],
        "testsDigest": str(tests_digest or "")[:64],
        "fixturesDigest": str(fixtures_digest or "")[:64],
        "envVersion": {
            "python": str(env_clean.get("python") or "")[:24],
            "platform": str(env_clean.get("platform") or "")[:24],
            "machine": str(env_clean.get("machine") or "")[:24],
        },
        "policyDigest": str(policy_digest or "")[:64],
        "testCases": clean_cases,
        "testCasesComplete": eff_complete,
        "skippedCount": skipped_count if (skipped_count is None or (type(skipped_count) is int and skipped_count >= 0)) else None,
        "result": {
            "status": str(result_status or "unknown")[:24],
            "exitCode": exit_code if type(exit_code) is int else None,
        },
        "logDigest": eff_log_digest,
        "logTruncated": bool(log_truncated),
        "evidenceGaps": list(dict.fromkeys(eff_gaps)),
        "midRunInputChanged": bool(mid_run_input_changed),
        "waitExhausted": bool(wait_exhausted),
        "conflict": bool(conflict),
        "cancelled": bool(cancelled),
        "source": str(source or "hook")[:32],
    }
    if type(step) is int and step >= 0:
        rec["step"] = step
    if type(seq) is int and seq >= 0:
        rec["seq"] = seq
    val = validate_execution_receipt(rec)
    rec["queryOnly"] = val["queryOnly"]
    rec["reusable"] = val["reusable"]
    return rec


def validate_execution_receipt(rec: Any) -> dict[str, Any]:
    """校验执行记录是否具备全部真实关键字段；缺项/占位/截断一律降级为 queryOnly=True, reusable=False。"""
    if not isinstance(rec, dict):
        return {"queryOnly": True, "reusable": False, "missingFields": list(REQUIRED_RECEIPT_FIELDS)}
    missing: list[str] = []
    for field in REQUIRED_RECEIPT_FIELDS:
        if field not in rec:
            missing.append(field)
            continue
        val = rec[field]
        if field == "revision":
            if type(val) is not int or val < 0:
                missing.append(field)
        elif field == "skippedCount":
            if type(val) is not int or val < 0:
                missing.append(field)
        elif field == "worktree":
            if not isinstance(val, dict) or val.get("status") != "ok" or not val.get("digest"):
                missing.append(field)
        elif field == "result":
            if not isinstance(val, dict) or not val.get("status"):
                missing.append(field)
        elif field == "envVersion":
            if not isinstance(val, dict) or not val.get("python"):
                missing.append(field)
        elif field == "runtimeIdentity":
            if not isinstance(val, dict) or not val.get("buildDigest") or not val.get("python"):
                missing.append(field)
        elif field == "testCases":
            if rec.get("testCasesComplete") is False or not _bounded_cases(val)[1]:
                missing.append(field)
        elif field == "parentSession":
            if not isinstance(val, str) or not val.strip() or val.strip() == "default":
                missing.append(field)
        elif field == "project":
            if not isinstance(val, str) or not val.strip() or val.strip() == "default":
                missing.append(field)
        elif field == "planId":
            if not isinstance(val, str) or not val.strip() or val.strip() == "unplanned":
                missing.append(field)
        else:
            if not isinstance(val, str) or not val.strip():
                missing.append(field)

    gaps = rec.get("evidenceGaps") if isinstance(rec.get("evidenceGaps"), list) else []
    truncated = bool(rec.get("logTruncated"))
    res_obj = rec.get("result") if isinstance(rec.get("result"), dict) else {}
    res_status = str(res_obj.get("status") or "")
    res_exit = res_obj.get("exitCode")
    non_terminal_or_invalid = bool(
        res_status not in ("passed", "failed")
        or type(res_exit) is not int
        or rec.get("conflict")
        or rec.get("cancelled")
        or rec.get("midRunInputChanged")
        or rec.get("waitExhausted")
    )
    query_only = bool(missing or gaps or truncated or non_terminal_or_invalid)
    reusable = bool(
        not query_only
        and res_status == "passed"
        and res_exit == 0
        and rec.get("skippedCount") == 0
    )
    return {"queryOnly": query_only, "reusable": reusable, "missingFields": list(dict.fromkeys(missing))}


def compute_reuse_advice(
    current_ctx: dict[str, Any],
    existing_receipts: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """并行计算复用建议（暂不跳过任何检查，skipEnforced 恒为 False）。"""
    cur_bi = current_ctx.get("build_identity") if isinstance(current_ctx.get("build_identity"), dict) else {}
    cur_pkg = _norm_package_digest(cur_bi)
    cur_ver = str(cur_bi.get("version") or "")
    cur_wt = compact_snapshot(current_ctx.get("worktree")) if isinstance(current_ctx.get("worktree"), dict) else {}
    cur_cmd = command_label(str(current_ctx.get("command") or ""))[:120]
    cur_args_digest = hashlib.sha256(str(current_ctx.get("command_args") or "").encode("utf-8")).hexdigest()[:32]
    cur_env = current_ctx.get("env_version") if isinstance(current_ctx.get("env_version"), dict) else compute_env_identity()

    reasons: list[str] = []
    same_ver_diff_pkg = False
    for rec in reversed(list(existing_receipts or [])):
        if not isinstance(rec, dict):
            continue
        if cur_cmd and str(rec.get("command") or "") != cur_cmd:
            continue
        val = validate_execution_receipt(rec)
        if not val["reusable"]:
            if rec.get("conflict"):
                reasons.append("receipt_conflict")
            elif rec.get("cancelled"):
                reasons.append("cancelled")
            elif rec.get("midRunInputChanged"):
                reasons.append("mid_run_input_changed")
            elif rec.get("waitExhausted"):
                reasons.append("wait_exhausted")
            elif val["queryOnly"]:
                reasons.append("legacy_query_only")
            elif rec.get("skippedCount") not in (0, None):
                reasons.append("skipped_tests")
            else:
                reasons.append("previous_not_passed")
            continue
        rec_bi = rec.get("buildIdentity") if isinstance(rec.get("buildIdentity"), dict) else {}
        rec_ver = str(rec_bi.get("version") or "")
        if str(rec.get("packageDigest") or "") != cur_pkg:
            reasons.append("package_digest_changed")
            if cur_ver and rec_ver and cur_ver == rec_ver:
                same_ver_diff_pkg = True
            continue
        if "project" in current_ctx:
            cur_proj = str(current_ctx.get("project") or "").strip()
            rec_proj = str(rec.get("project") or "").strip()
            if not cur_proj or rec_proj != cur_proj:
                reasons.append("project_changed")
                continue
        if "parent_session" in current_ctx:
            cur_parent = str(current_ctx.get("parent_session") or "").strip()
            rec_parent = str(rec.get("parentSession") or "").strip()
            if not cur_parent or rec_parent != cur_parent:
                reasons.append("parent_session_changed")
                continue
        if isinstance(current_ctx.get("runtime_identity"), dict):
            cur_rt = current_ctx["runtime_identity"]
            rec_rt = rec.get("runtimeIdentity") if isinstance(rec.get("runtimeIdentity"), dict) else {}
            rt_mismatch = False
            for rt_key in ("pluginRootDigest", "pythonExecDigest"):
                cur_rv = str(cur_rt.get(rt_key) or "").strip()
                rec_rv = str(rec_rt.get(rt_key) or "").strip()
                if not cur_rv or rec_rv != cur_rv:
                    reasons.append(f"{rt_key}_changed")
                    rt_mismatch = True
                    break
            if rt_mismatch:
                continue
        if rec.get("revision") != current_ctx.get("revision"):
            reasons.append("revision_changed")
            continue
        if str(rec.get("planId") or "") != str(current_ctx.get("plan_id") or ""):
            reasons.append("plan_changed")
            continue
        rec_wt = rec.get("worktree") if isinstance(rec.get("worktree"), dict) else {}
        if cur_wt.get("status") != "ok" or rec_wt.get("digest") != cur_wt.get("digest") or rec_wt.get("scopeId") != cur_wt.get("scopeId"):
            reasons.append("worktree_changed")
            continue
        if str(rec.get("commandArgsDigest") or "") != cur_args_digest:
            reasons.append("command_args_changed")
            continue
        for k_ctx, k_rec in (
            ("inputs_digest", "inputsDigest"),
            ("dependencies_digest", "dependenciesDigest"),
            ("tests_digest", "testsDigest"),
            ("fixtures_digest", "fixturesDigest"),
            ("policy_digest", "policyDigest"),
        ):
            cur_v = str(current_ctx.get(k_ctx) or "")
            rec_v = str(rec.get(k_rec) or "")
            if not cur_v or rec_v != cur_v:
                reasons.append(f"{k_rec}_changed")
                break
        else:
            rec_env = rec.get("envVersion") if isinstance(rec.get("envVersion"), dict) else {}
            if rec_env.get("python") != cur_env.get("python") or rec_env.get("platform") != cur_env.get("platform") or rec_env.get("machine") != cur_env.get("machine"):
                reasons.append("env_version_changed")
                continue
            return {
                "skipEnforced": False,
                "advice": "candidate_reuse_only",
                "matchedReceiptId": str(rec.get("executionId") or ""),
                "reasons": [],
                "sameVersionDifferentPackage": False,
            }

    if not reasons:
        reasons.append("no_prior_receipt")
    return {
        "skipEnforced": False,
        "advice": "rerun",
        "matchedReceiptId": "",
        "reasons": list(dict.fromkeys(reasons))[:8],
        "sameVersionDifferentPackage": same_ver_diff_pkg,
    }


def classify_receipt_state(
    *,
    received: bool,
    passed: bool,
    identity_verified: bool = True,
    unresolved_count: int = 0,
    conflict: bool = False,
    cancelled: bool = False,
    wait_exhausted: bool = False,
    window_gap: bool = False,
    file_replaced: bool = False,
) -> str:
    """严格三分回执状态：not_received / reconciled_with_issue / certified。"""
    if wait_exhausted:
        return "reconciled_with_issue"
    if not received:
        return "not_received"
    if (
        conflict
        or cancelled
        or window_gap
        or file_replaced
        or not passed
        or not identity_verified
        or unresolved_count > 0
    ):
        return "reconciled_with_issue"
    return "certified"


def should_redispatch_execution(
    dispatch_ledger: dict[str, Any] | None,
    *,
    target_digest: str = "",
    dispatch_id: str = "",
    require_started_or_post: bool = False,
) -> dict[str, Any]:
    """重启/额度恢复及 Hook 派发前检查同一执行是否活跃、未完成、中断或冲突，防止重复派发。"""
    ledger = dispatch_ledger if isinstance(dispatch_ledger, dict) else {}
    # 跨多条目按最高优先级判定：conflict > interrupted/unknown > active，避免先遍历到 active 掩盖冲突
    best_conflict: dict[str, Any] | None = None
    best_reconcile: dict[str, Any] | None = None
    best_active: dict[str, Any] | None = None
    for key, ent in ledger.items():
        if not isinstance(ent, dict):
            continue
        exact_id_match = bool(
            dispatch_id and (key == dispatch_id or str(ent.get("dispatchId") or "") == dispatch_id)
        )
        target_match = bool(target_digest and str(ent.get("targetDigest") or "") == target_digest)
        if not exact_id_match and not target_match:
            continue
        if ent.get("conflict") is True and best_conflict is None:
            best_conflict = {
                "allowDispatch": False,
                "action": "resolve_conflict",
                "reason": "identity_conflict",
                "dispatchId": str(ent.get("dispatchId") or key),
            }
        elif (ent.get("interrupted") is True or str(ent.get("receiptState") or "") == "unknown") and best_reconcile is None:
            best_reconcile = {
                "allowDispatch": False,
                "action": "reconcile_first",
                "reason": "reconcile_unknown_first",
                "dispatchId": str(ent.get("dispatchId") or key),
            }
        elif ent.get("active") is True and best_active is None:
            is_materialized = bool(
                exact_id_match
                or str(ent.get("subagentId") or "").strip()
                or ent.get("postSeen") is True
                or ent.get("reconciledAfterRestart") is True
            )
            if not require_started_or_post or is_materialized:
                best_active = {
                    "allowDispatch": False,
                    "action": "wait_existing",
                    "reason": "execution_still_active",
                    "dispatchId": str(ent.get("dispatchId") or key),
                }
    if best_conflict is not None:
        return best_conflict
    if best_reconcile is not None:
        return best_reconcile
    if best_active is not None:
        return best_active
    return {
        "allowDispatch": True,
        "action": "allow_new",
        "reason": "",
        "dispatchId": "",
    }


def sanitize_build_identity(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    ver = str(raw.get("version") or "").strip()[:32]
    digest = str(raw.get("buildDigest") or "").strip().lower()[:64]
    if not ver and not digest:
        return {}
    if digest and not _HEX64_RE.fullmatch(digest):
        digest = ""
    out: dict[str, Any] = {"version": ver, "buildDigest": digest}
    if type(raw.get("fileCount")) is int and raw["fileCount"] >= 0:
        out["fileCount"] = raw["fileCount"]
    return out


def sanitize_runtime_identity(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    digest = str(raw.get("buildDigest") or "").strip().lower()[:64]
    if digest and not _HEX64_RE.fullmatch(digest):
        digest = ""
    out: dict[str, Any] = {
        "version": str(raw.get("version") or "").strip()[:32],
        "buildDigest": digest,
        "python": str(raw.get("python") or "").strip()[:24],
        "pythonExecDigest": str(raw.get("pythonExecDigest") or "").strip().lower()[:32],
        "platform": str(raw.get("platform") or "").strip()[:24],
        "machine": str(raw.get("machine") or "").strip()[:24],
        "pluginRootDigest": str(raw.get("pluginRootDigest") or "").strip().lower()[:32],
    }
    if type(raw.get("fileCount")) is int and raw["fileCount"] >= 0:
        out["fileCount"] = raw["fileCount"]
    return out


def sanitize_reuse_advice(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    adv = str(raw.get("advice") or "rerun")
    if adv not in ("rerun", "candidate_reuse_only"):
        adv = "rerun"
    reasons = [str(r)[:48] for r in (raw.get("reasons") or []) if isinstance(r, str) and r][:8]
    return {
        "skipEnforced": False,
        "advice": adv,
        "matchedReceiptId": str(raw.get("matchedReceiptId") or "")[:64],
        "reasons": reasons,
        "sameVersionDifferentPackage": bool(raw.get("sameVersionDifferentPackage")),
    }


def sanitize_execution_receipts(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[-_MAX_EXECUTION_RECEIPTS:]:
        if not isinstance(item, dict):
            continue
        clean_res = item.get("result") if isinstance(item.get("result"), dict) else {}
        clean_env = item.get("envVersion") if isinstance(item.get("envVersion"), dict) else {}
        clean_bi = sanitize_build_identity(item.get("buildIdentity"))
        clean_rt = sanitize_runtime_identity(item.get("runtimeIdentity"))
        if not clean_rt and (clean_bi or clean_env):
            clean_rt = {
                "version": str(clean_bi.get("version") or "")[:32],
                "buildDigest": str(clean_bi.get("buildDigest") or "")[:64],
                "python": str(clean_env.get("python") or "")[:24],
                "pythonExecDigest": "",
                "platform": str(clean_env.get("platform") or "")[:24],
                "machine": str(clean_env.get("machine") or "")[:24],
                "pluginRootDigest": "",
            }
        clean_cases, cases_intact = _bounded_cases(item.get("testCases"))
        raw_log_truncated = bool(item.get("logTruncated"))
        clean_gaps = _merge_bounded_gaps(
            [str(g)[:48] for g in (item.get("evidenceGaps") or []) if isinstance(g, str) and g],
            ["log_truncated"] if raw_log_truncated else [],
        )
        clean: dict[str, Any] = {
            "executionId": str(item.get("executionId") or "")[:64],
            "eventKey": str(item.get("eventKey") or "")[:64],
            "project": redact(str(item.get("project") or ""))[:48],
            "parentSession": str(item.get("parentSession") or "")[:80],
            "planId": str(item.get("planId") or "")[:32],
            "revision": item["revision"] if type(item.get("revision")) is int and item["revision"] >= 0 else 0,
            "worktree": compact_snapshot(item.get("worktree")),
            "buildIdentity": clean_bi,
            "runtimeIdentity": clean_rt,
            "packageDigest": str(item.get("packageDigest") or "")[:100],
            "command": command_label(str(item.get("command") or ""))[:120],
            "commandArgsDigest": str(item.get("commandArgsDigest") or "")[:64],
            "inputsDigest": str(item.get("inputsDigest") or "")[:64],
            "dependenciesDigest": str(item.get("dependenciesDigest") or "")[:64],
            "testsDigest": str(item.get("testsDigest") or "")[:64],
            "fixturesDigest": str(item.get("fixturesDigest") or "")[:64],
            "envVersion": {
                "python": str(clean_env.get("python") or "")[:24],
                "platform": str(clean_env.get("platform") or "")[:24],
                "machine": str(clean_env.get("machine") or "")[:24],
            },
            "policyDigest": str(item.get("policyDigest") or "")[:64],
            "testCases": clean_cases,
            "testCasesComplete": cases_intact and bool(item.get("testCasesComplete", not clean_gaps)) and not raw_log_truncated,
            "skippedCount": item["skippedCount"] if type(item.get("skippedCount")) is int and item["skippedCount"] >= 0 else None,
            "result": {
                "status": str(clean_res.get("status") or "unknown")[:24],
                "exitCode": clean_res.get("exitCode") if type(clean_res.get("exitCode")) is int else None,
            },
            "logDigest": str(item.get("logDigest") or "")[:64],
            "logTruncated": bool(item.get("logTruncated")),
            "evidenceGaps": clean_gaps,
            "midRunInputChanged": bool(item.get("midRunInputChanged")),
            "waitExhausted": bool(item.get("waitExhausted")),
            "conflict": bool(item.get("conflict")),
            "cancelled": bool(item.get("cancelled")),
            "source": str(item.get("source") or "hook")[:32],
        }
        if type(item.get("step")) is int and item["step"] >= 0:
            clean["step"] = item["step"]
        if type(item.get("seq")) is int and item["seq"] >= 0:
            clean["seq"] = item["seq"]
        val = validate_execution_receipt(clean)
        clean["queryOnly"] = val["queryOnly"]
        clean["reusable"] = val["reusable"]
        out.append(clean)
    return out


def sanitize_dispatch_ledger(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in list(raw.items())[-_MAX_DISPATCH_LEDGER:]:
        if not isinstance(k, str) or not k or not isinstance(v, dict):
            continue
        pos = v.get("lastCheckedPosition") if isinstance(v.get("lastCheckedPosition"), dict) else {}
        rs = str(v.get("receiptState") or "not_received")
        if rs not in (*RECEIPT_STATES, "unknown"):
            rs = "unknown"
        out[k[:64]] = {
            "dispatchId": str(v.get("dispatchId") or k)[:64],
            "seq": v["seq"] if type(v.get("seq")) is int and v["seq"] >= 0 else 0,
            "revision": v["revision"] if type(v.get("revision")) is int and v["revision"] >= 0 else 0,
            "planId": str(v.get("planId") or "")[:32],
            "targetDigest": str(v.get("targetDigest") or "")[:32],
            "role": redact(str(v.get("role") or ""))[:64],
            "subagentId": str(v.get("subagentId") or "")[:128],
            "lastCheckedPosition": {
                "step": pos["step"] if type(pos.get("step")) is int and pos["step"] >= 0 else None,
                "seq": pos["seq"] if type(pos.get("seq")) is int and pos["seq"] >= 0 else None,
                "offset": pos["offset"] if type(pos.get("offset")) is int and pos["offset"] >= 0 else None,
                "fileDev": pos["fileDev"] if type(pos.get("fileDev")) is int and pos["fileDev"] >= 0 else None,
                "fileIno": pos["fileIno"] if type(pos.get("fileIno")) is int and pos["fileIno"] >= 0 else None,
                "fileSize": pos["fileSize"] if type(pos.get("fileSize")) is int and pos["fileSize"] >= 0 else None,
            },
            "cancelled": bool(v.get("cancelled")),
            "conflict": bool(v.get("conflict")),
            "active": bool(v.get("active")),
            "postSeen": bool(v.get("postSeen")),
            "interrupted": bool(v.get("interrupted")),
            "reconciledAfterRestart": bool(v.get("reconciledAfterRestart")),
            "receiptState": rs,
            "reason": redact(str(v.get("reason") or ""))[:48],
        }
    return out


def sanitize_receipt_summary(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    rs = str(raw.get("receiptState") or "not_received")
    if rs not in RECEIPT_STATES:
        rs = "not_received"
    dispatches: list[dict[str, Any]] = []
    for item in (raw.get("dispatches") or [])[:32]:
        if isinstance(item, dict):
            cleaned_map = sanitize_dispatch_ledger({str(item.get("dispatchId") or "d"): item})
            if cleaned_map:
                dispatches.append(next(iter(cleaned_map.values())))
    rec_action = str(raw.get("recoveryAction") or "allow_new")
    if rec_action not in ("allow_new", "wait_existing", "reconcile_first", "resolve_conflict"):
        rec_action = "allow_new"
    return {
        "receiptState": rs,
        "deliveryPassed": bool(raw.get("deliveryPassed")),
        "waitExhausted": bool(raw.get("waitExhausted")),
        "executionCount": raw["executionCount"] if type(raw.get("executionCount")) is int and raw["executionCount"] >= 0 else 0,
        "queryOnlyCount": raw["queryOnlyCount"] if type(raw.get("queryOnlyCount")) is int and raw["queryOnlyCount"] >= 0 else 0,
        "dispatchCount": raw["dispatchCount"] if type(raw.get("dispatchCount")) is int and raw["dispatchCount"] >= 0 else 0,
        "activeDispatchCount": raw["activeDispatchCount"] if type(raw.get("activeDispatchCount")) is int and raw["activeDispatchCount"] >= 0 else 0,
        "unknownDispatchCount": raw["unknownDispatchCount"] if type(raw.get("unknownDispatchCount")) is int and raw["unknownDispatchCount"] >= 0 else 0,
        "conflictCount": raw["conflictCount"] if type(raw.get("conflictCount")) is int and raw["conflictCount"] >= 0 else 0,
        "cancelledCount": raw["cancelledCount"] if type(raw.get("cancelledCount")) is int and raw["cancelledCount"] >= 0 else 0,
        "recoveryAction": rec_action,
        "recoveryReasons": [str(r)[:48] for r in (raw.get("recoveryReasons") or []) if isinstance(r, str) and r][:8],
        "buildIdentity": sanitize_build_identity(raw.get("buildIdentity")),
        "runtimeIdentity": sanitize_runtime_identity(raw.get("runtimeIdentity")),
        "reuseAdvice": sanitize_reuse_advice(raw.get("reuseAdvice")),
        "dispatches": dispatches,
    }


_EMPTY_ARGS_DIGEST = hashlib.sha256(b"").hexdigest()[:32]


def _has_receipt_identity_drift(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """检查同 eventKey 两次回执之间是否存在构建、执行、输入、依赖或参数身份漂移。"""
    if old.get("revision") != new.get("revision"):
        return True
    for key in (
        "executionId",
        "planId",
        "command",
        "parentSession",
        "project",
        "packageDigest",
        "inputsDigest",
        "dependenciesDigest",
        "testsDigest",
        "fixturesDigest",
        "policyDigest",
    ):
        old_v = str(old.get(key) or "").strip()
        new_v = str(new.get(key) or "").strip()
        if old_v and new_v and old_v != new_v:
            return True
    for int_key in ("step", "seq"):
        old_i = old.get(int_key)
        new_i = new.get(int_key)
        if type(old_i) is int and type(new_i) is int and old_i != new_i:
            return True
    nested_keys = (
        ("worktree", ("digest", "scopeId")),
        ("buildIdentity", ("version", "buildDigest")),
        (
            "runtimeIdentity",
            ("version", "buildDigest", "python", "pythonExecDigest", "platform", "machine", "pluginRootDigest"),
        ),
        ("envVersion", ("python", "platform", "machine")),
    )
    for field, sub_keys in nested_keys:
        old_map = old.get(field) if isinstance(old.get(field), dict) else {}
        new_map = new.get(field) if isinstance(new.get(field), dict) else {}
        for sk in sub_keys:
            old_sv = str(old_map.get(sk) or "").strip()
            new_sv = str(new_map.get(sk) or "").strip()
            if old_sv and new_sv and old_sv != new_sv:
                return True
    old_args_d = str(old.get("commandArgsDigest") or "").strip()
    new_args_d = str(new.get("commandArgsDigest") or "").strip()
    # 对称豁免乱序到达中 transcript_async 缺失参数的一侧；非 async 空参数漂移仍严格判冲突
    async_missing_args = (
        (
            str(new.get("source") or "") == "transcript_async"
            and (not new_args_d or new_args_d == _EMPTY_ARGS_DIGEST)
        )
        or (
            str(old.get("source") or "") == "transcript_async"
            and (not old_args_d or old_args_d == _EMPTY_ARGS_DIGEST)
        )
    )
    if not async_missing_args and old_args_d and new_args_d and old_args_d != new_args_d:
        return True
    return False


def _evidence_completeness_rank(rec: dict[str, Any]) -> tuple[int, int, int, int, int]:
    """比较两次同身份回执的真实证据完整度（严禁用贫乏/截断日志覆盖完整证据）。"""
    has_clean_log = 1 if (rec.get("logDigest") and not rec.get("logTruncated")) else 0
    cases_complete = 1 if (rec.get("testCasesComplete") is True and not rec.get("logTruncated")) else 0
    cases = rec.get("testCases") if isinstance(rec.get("testCases"), list) else []
    gaps = rec.get("evidenceGaps") if isinstance(rec.get("evidenceGaps"), list) else []
    has_skip = 1 if (type(rec.get("skippedCount")) is int and int(rec["skippedCount"]) >= 0) else 0
    return (has_clean_log, cases_complete, len(cases), has_skip, -len(gaps))


def _merge_same_identity_receipt(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """在同身份、无冲突前提下保真合并延迟终态与原记录完整字段。"""
    merged = dict(new)
    if str(old.get("executionId") or "").strip():
        merged["executionId"] = old["executionId"]
    old_args_d = str(old.get("commandArgsDigest") or "").strip()
    new_args_d = str(new.get("commandArgsDigest") or "").strip()
    if old_args_d and old_args_d != _EMPTY_ARGS_DIGEST and (
        not new_args_d or new_args_d == _EMPTY_ARGS_DIGEST
    ):
        merged["commandArgsDigest"] = old_args_d
    for keep_key in (
        "planId",
        "project",
        "parentSession",
        "command",
        "inputsDigest",
        "dependenciesDigest",
        "testsDigest",
        "fixturesDigest",
        "policyDigest",
        "packageDigest",
    ):
        if not str(merged.get(keep_key) or "").strip() and str(old.get(keep_key) or "").strip():
            merged[keep_key] = old[keep_key]
    for opt_key in ("step", "seq", "worktree", "buildIdentity", "runtimeIdentity", "envVersion"):
        if not merged.get(opt_key) and old.get(opt_key):
            merged[opt_key] = old[opt_key]
    old_rank = _evidence_completeness_rank(old)
    new_rank = _evidence_completeness_rank(new)
    if old_rank > new_rank:
        for ev_key in (
            "logDigest",
            "logTruncated",
            "testCases",
            "testCasesComplete",
            "skippedCount",
            "evidenceGaps",
        ):
            merged[ev_key] = old.get(ev_key)
    # 截断标志与不可洗故障缺口粘性有界保留；任一方向用更完整证据覆盖贫乏侧（new_rank != old_rank 且未截断）时，
    # 允许完整证据替代贫乏侧临时缺口（如 missing_test_cases / missing_skipped_count），同秩合并则保留双侧全部非空缺口。
    old_gaps = [g for g in (old.get("evidenceGaps") or []) if isinstance(g, str) and g]
    new_gaps = [g for g in (new.get("evidenceGaps") or []) if isinstance(g, str) and g]
    base_gaps = list(merged.get("evidenceGaps") or [])
    if bool(old.get("logTruncated")) or bool(new.get("logTruncated")):
        merged["logTruncated"] = True
        merged["testCasesComplete"] = False
        merged["evidenceGaps"] = _merge_bounded_gaps([*base_gaps, *old_gaps, *new_gaps], ["log_truncated"])
    elif new_rank != old_rank:
        kept_non_wash = [g for g in (*old_gaps, *new_gaps) if g in _NON_WASHABLE_GAPS]
        if kept_non_wash:
            merged["evidenceGaps"] = _merge_bounded_gaps(base_gaps, kept_non_wash)
    elif old_gaps or new_gaps:
        merged["evidenceGaps"] = _merge_bounded_gaps(base_gaps, [*old_gaps, *new_gaps])
    val = validate_execution_receipt(merged)
    merged["queryOnly"] = val["queryOnly"]
    merged["reusable"] = val["reusable"]
    return merged


def _mark_conflict_receipt(
    old: dict[str, Any],
    receipt: dict[str, Any],
    *,
    old_status: str,
    new_status: str,
) -> dict[str, Any]:
    """标记不可复用、仅查询的冲突回执；失败优先、取消与输入变化标志只增不减。"""
    conflict_rec = dict(old)
    conflict_rec["conflict"] = True
    if receipt.get("cancelled"):
        conflict_rec["cancelled"] = True
    if receipt.get("midRunInputChanged"):
        conflict_rec["midRunInputChanged"] = True
    if receipt.get("waitExhausted"):
        conflict_rec["waitExhausted"] = True
    if bool(old.get("logTruncated")) or bool(receipt.get("logTruncated")):
        conflict_rec["logTruncated"] = True
        conflict_rec["testCasesComplete"] = False
        conflict_rec["evidenceGaps"] = _merge_bounded_gaps(
            list(conflict_rec.get("evidenceGaps") or []), ["log_truncated"]
        )
    new_gaps = [g for g in (receipt.get("evidenceGaps") or []) if isinstance(g, str) and g]
    if new_gaps:
        conflict_rec["evidenceGaps"] = _merge_bounded_gaps(
            list(conflict_rec.get("evidenceGaps") or []), new_gaps
        )
    if old_status == "failed" or new_status == "failed":
        conflict_rec["result"] = {
            "status": "failed",
            "exitCode": (receipt.get("result") or {}).get("exitCode")
            if new_status == "failed"
            else (old.get("result") or {}).get("exitCode"),
        }
    val = validate_execution_receipt(conflict_rec)
    conflict_rec["queryOnly"] = val["queryOnly"]
    conflict_rec["reusable"] = val["reusable"]
    return conflict_rec


def record_execution_receipt_idempotent(
    session: dict[str, Any],
    receipt: dict[str, Any],
) -> tuple[bool, bool]:
    """幂等写入独立执行记录：重复同结论不重复结算；同 eventKey 相反结论或漂移标 conflict=True。

    若旧记录为无终态 unknown（含已带非空日志的宿主 PostToolUse 样本），而同身份延迟回执带来
    真实终态（passed/failed + 整型 exitCode），且双方均无冲突/取消/途中变更/等待耗尽，则保真
    提升为真实终态并保留原 commandArgsDigest、身份字段与更完整的证据。
    返回 (changed, conflict_detected)。
    """
    existing = list(session.get("executionReceipts") or [])
    ev_key = str(receipt.get("eventKey") or "").strip()
    new_res = receipt.get("result") if isinstance(receipt.get("result"), dict) else {}
    new_status = str(new_res.get("status") or "unknown")
    new_exit = new_res.get("exitCode")
    if ev_key:
        for idx, old in enumerate(existing):
            if not isinstance(old, dict) or str(old.get("eventKey") or "") != ev_key:
                continue
            old_res = old.get("result") if isinstance(old.get("result"), dict) else {}
            old_status = str(old_res.get("status") or "unknown")
            old_exit = old_res.get("exitCode")
            if _has_receipt_identity_drift(old, receipt):
                existing[idx] = _mark_conflict_receipt(
                    old, receipt, old_status=old_status, new_status=new_status
                )
                session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
                return True, True
            if old_status == new_status and bool(old.get("midRunInputChanged")) == bool(receipt.get("midRunInputChanged")):
                has_new_bad_flag = bool(
                    (receipt.get("cancelled") and not old.get("cancelled"))
                    or (receipt.get("conflict") and not old.get("conflict"))
                    or (receipt.get("waitExhausted") and not old.get("waitExhausted"))
                )
                has_diff_exit = bool(
                    type(old_exit) is int and type(new_exit) is int and old_exit != new_exit
                )
                if has_new_bad_flag or has_diff_exit:
                    existing[idx] = _mark_conflict_receipt(
                        old, receipt, old_status=old_status, new_status=new_status
                    )
                    session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
                    return True, True
                old_impaired = bool(
                    old.get("conflict")
                    or old.get("cancelled")
                    or old.get("waitExhausted")
                    or old.get("midRunInputChanged")
                )
                new_impaired = bool(
                    receipt.get("conflict")
                    or receipt.get("cancelled")
                    or receipt.get("waitExhausted")
                    or receipt.get("midRunInputChanged")
                )
                sticky_trunc_added = bool(receipt.get("logTruncated")) and not bool(old.get("logTruncated"))
                old_args_d = str(old.get("commandArgsDigest") or "").strip()
                new_args_d = str(receipt.get("commandArgsDigest") or "").strip()
                args_upgraded = bool(
                    old_args_d in ("", _EMPTY_ARGS_DIGEST)
                    and new_args_d
                    and new_args_d != _EMPTY_ARGS_DIGEST
                    and str(old.get("source") or "").strip() == "transcript_async"
                )
                # 若旧记录缺更完整证据、异步空参数可无冲突补全，或新回执新增截断标记，且双方均未处冲突/取消/超限/途中改动状态，则保真合并（不增加条数）
                if (
                    not old_impaired
                    and not new_impaired
                    and (
                        sticky_trunc_added
                        or args_upgraded
                        or _evidence_completeness_rank(receipt) > _evidence_completeness_rank(old)
                        or (type(old_exit) is not int and type(new_exit) is int)
                    )
                ):
                    existing[idx] = _merge_same_identity_receipt(old, receipt)
                    session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
                    return True, False
                old_gaps = [str(g)[:48] for g in (old.get("evidenceGaps") or []) if isinstance(g, str) and g]
                new_gaps = [str(g)[:48] for g in (receipt.get("evidenceGaps") or []) if isinstance(g, str) and g]
                merged_gaps = _merge_bounded_gaps(
                    old_gaps, [*new_gaps, *(["log_truncated"] if sticky_trunc_added else [])]
                )
                if sticky_trunc_added or merged_gaps != old_gaps:
                    # 无论是否已受损或是否新增截断标记，均幂等有界合入非空新缺口且绝不清除既有故障标志
                    updated = dict(old)
                    if sticky_trunc_added:
                        updated["logTruncated"] = True
                        updated["testCasesComplete"] = False
                    updated["evidenceGaps"] = merged_gaps
                    val = validate_execution_receipt(updated)
                    updated["queryOnly"] = val["queryOnly"]
                    updated["reusable"] = val["reusable"]
                    existing[idx] = updated
                    session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
                    return True, False
                return False, False
            # 若旧记录是 PostToolUse 提前写入的无终态 unknown（即使已带非空输出 logDigest），
            # 而同身份迟到回执带来真实终态（passed/failed + 整型 exitCode），无取消/冲突/途中改动/超限时保真提升
            can_promote = bool(
                old_status == "unknown"
                and type(old_exit) is not int
                and new_status in ("passed", "failed")
                and type(new_exit) is int
                and not old.get("conflict")
                and not old.get("cancelled")
                and not old.get("midRunInputChanged")
                and not old.get("waitExhausted")
                and not receipt.get("conflict")
                and not receipt.get("cancelled")
                and not receipt.get("midRunInputChanged")
                and not receipt.get("waitExhausted")
            )
            if can_promote:
                existing[idx] = _merge_same_identity_receipt(old, receipt)
                session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
                return True, False
            # 同调用出现相反或冲突结论：标 conflict 且不可复用，绝不覆盖明确失败为成功
            existing[idx] = _mark_conflict_receipt(
                old, receipt, old_status=old_status, new_status=new_status
            )
            session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
            return True, True
    existing.append(receipt)
    session["executionReceipts"] = existing[-_MAX_EXECUTION_RECEIPTS:]
    return True, False
