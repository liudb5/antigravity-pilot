"""Per-revision evidence. Only exact reruns can resolve an open failure."""
from __future__ import annotations

import fnmatch
import re
import shlex
import time
from pathlib import Path
from typing import Any

from core.redaction import command_label, fingerprint, redact
from core.worktree import compact_snapshot

MAX_CHECKS = 96
STATES = frozenset({"passed", "failed", "unknown", "untested", "stale"})
BLIND_REVIEW_STATUSES = frozenset(
    {"passed", "blocked", "needs_human_review", "failed", "stale", "pending", "not_applicable"}
)
BLIND_REVIEW_PURPOSES = frozenset({"blind_review", "investigation", "unknown"})
BLIND_REVIEW_CONCLUSIONS = frozenset({"passed", "blocked", "inconclusive", "failed", "none", "legacy_bool"})
# 不影响退出码的输出重定向（文件描述符复制与丢弃到 /dev/null），须以空白与前文分隔
_EXIT_NEUTRAL_REDIRECT_RE = re.compile(
    r"\s+(?:&>\s*/dev/null|\d*>&\d+|\d*>\s*/dev/null)(?=$|\s|[;|&)])"
)
# 发布层绑定标识校验：仅接受完整 Git 提交哈希（40 位 SHA-1 / 64 位 SHA-256）与完整 SHA-256 产物摘要
_FULL_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_ARTIFACT_DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")


def normalize_release_commit(raw: Any) -> str:
    """校验并归一化完整 Git 提交哈希（40 位 SHA-1 或 64 位 SHA-256）；非法或截断返回空串。"""
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    return val if _FULL_COMMIT_RE.fullmatch(val) else ""


def normalize_artifact_digest(raw: Any) -> str:
    """校验并归一化完整 SHA-256 产物摘要（允许可选 sha256: 前缀）；非法返回空串。"""
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    m = _ARTIFACT_DIGEST_RE.fullmatch(val)
    return f"sha256:{m.group(1)}" if m else ""


def _parse_release_binding(container: dict[str, Any]) -> tuple[str, str, bool]:
    """解析发布目标或回执中的完整 commit / artifactDigest，并标记是否含非法绑定值。"""
    invalid = bool(container.get("invalidBinding") is True)
    norm_commit = ""
    raw_commit = container.get("commit")
    if raw_commit is not None and not (isinstance(raw_commit, str) and not raw_commit.strip()):
        norm_commit = normalize_release_commit(raw_commit)
        if not norm_commit:
            invalid = True

    norm_artifact = ""
    raw_artifact = container.get("artifactDigest")
    if raw_artifact is not None and not (isinstance(raw_artifact, str) and not raw_artifact.strip()):
        norm_artifact = normalize_artifact_digest(raw_artifact)
        if not norm_artifact:
            invalid = True
    return norm_commit, norm_artifact, invalid
PENDING_META_KEYS = (
    "pendingStep",
    "pendingCallId",
    "pendingCmdHash",
    "pendingMinStep",
    "pendingRevision",
    "pendingMembers",
    "pendingLaunchFloor",
    "pendingSeq",
)
# 旧版会话把待对账定位写在检查项上，新版统一迁移到调用级队列 pendingReconciles
MAX_PENDING_RECONCILES = 64
# 已被调用认领的 transcript 结果行步号（仅存数字），防止旧版本结果被新版本复用
MAX_CLAIMED_STEPS = 128
# 按源码版本保存的最大水位记录数，供步号版本归属与区间计算使用
MAX_REVISION_STEPS = 32
# 组合检查完整通过记录上限（与待对账队列容量对齐，淘汰时优先避开仍有在途调用的组合键）
MAX_CHAIN_PASSES = MAX_PENDING_RECONCILES
# 脱敏证据账本上限（先进先出）：撤销或改判时按 (rev, seq) 全序重算受影响检查项
MAX_EVIDENCE_LOG = 128
# 账本外证据水位上限：记录被淘汰出账本（或旧会话迁移时既有）的每个检查键最新有效证据，撤销重算时一并参与比较
MAX_EVIDENCE_FLOOR = 192
FLOOR_KINDS = frozenset({"direct_fail", "direct_pass", "chain_pass", "member_pass", "unknown"})
# 只读脱敏证据计次：独立于 hostPayloadStats，避免影响既有精确字段断言
DEFAULT_EVIDENCE_STATS: dict[str, int] = {
    "missingReceipt": 0,
    "reconciledPass": 0,
    "reconciledFail": 0,
    "confirmedFail": 0,
    "worktreeOverflows": 0,
}


def bump_evidence_stat(session: dict[str, Any], field: str, delta: int = 1) -> None:
    """递增脱敏证据统计计次（仅保存非负整数）。"""
    if field not in DEFAULT_EVIDENCE_STATS or delta <= 0:
        return
    stats = session.get("evidenceStats")
    if not isinstance(stats, dict):
        stats = session["evidenceStats"] = DEFAULT_EVIDENCE_STATS.copy()
    stats[field] = int(stats.get(field) or 0) + delta


def normalize_check_command(command: str) -> str:
    """剥离不影响退出码的重定向，使 `pytest 2>&1` 与 `pytest` 归为同一检查项，
    且管道回退切分时不会把 `2>&1` 从中间断开成无法重跑的残缺命令。"""
    pieces: list[str] = []
    last = 0
    for match in _EXIT_NEUTRAL_REDIRECT_RE.finditer(command):
        before = command[:match.start()]
        # 位于引号内的文本属于参数值，保持原样（宁可按不可靠命令保守处理）
        if before.count("'") % 2 or before.count('"') % 2:
            continue
        pieces.append(command[last:match.start()])
        last = match.end()
    pieces.append(command[last:])
    return "".join(pieces).strip()


def split_chain(command: str) -> list[str]:
    """Only infer component success for a simple short-circuit AND chain."""
    # Quoted shell operators or redirections are intentionally treated conservatively.
    pieces = re.split(r"\s*&&\s*", command.strip())
    if any(not p or re.search(r"[;&|\n]", p) for p in pieces):
        return []
    try:
        for piece in pieces:
            shlex.split(piece)
    except ValueError:
        return []
    return pieces


def identity(command: str) -> str:
    return fingerprint(command.strip())


def semantic_identity(command: str) -> str:
    """按 shlex token 语义计算脱敏命令指纹，消除单双引号与冗余空白差异。"""
    norm = normalize_check_command(command)
    if not norm:
        return ""
    try:
        tokens = shlex.split(norm)
    except ValueError:
        tokens = norm.split()
    return fingerprint("\0".join(tokens))[:16] if tokens else ""


# 会改变目录或 shell 执行环境的控制命令：含此类前置段的 && 链不得拆分为彼此独立的根目录必需检查
_CONTEXT_CHAIN_COMMANDS: frozenset[str] = frozenset({
    "cd", "pushd", "popd", "export", "unset", "set", "source", ".",
    "shopt", "umask", "ulimit", "eval", "declare", "typeset", "readonly", "alias",
})
_ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_CMD_MODIFIER_TOKENS: frozenset[str] = frozenset({"env", "time", "nice", "command", "builtin"})


def _has_context_segment(parts: list[str]) -> bool:
    """判断 && 链片段中是否包含目录切换、环境导出或纯赋值等上下文依赖段。"""
    if len(parts) <= 1:
        return False
    for part in parts:
        try:
            tokens = shlex.split(part)
        except ValueError:
            return True
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if _ENV_ASSIGN_TOKEN_RE.match(tok):
                idx += 1
                continue
            if tok.lower() in _CMD_MODIFIER_TOKENS:
                idx += 1
                # 跳过修饰符自身的短选项或 `--`（如 `command -p cd a`、`builtin -- cd a`）
                while idx < len(tokens) and (tokens[idx] == "--" or (tokens[idx].startswith("-") and len(tokens[idx]) > 1)):
                    is_end = tokens[idx] == "--"
                    idx += 1
                    if is_end:
                        break
                continue
            break
        # 纯变量赋值段（无后续可执行命令）或命中目录/环境控制命令均视为上下文依赖段
        if idx >= len(tokens) or tokens[idx].lower() in _CONTEXT_CHAIN_COMMANDS:
            return True
    return False


_UNITTEST_STD_PATTERNS: tuple[str, ...] = ("test_*.py", "test*.py", "*_test.py", "*test*.py")
_SCOPE_RUNNERS: frozenset[str] = frozenset({"unittest", "pytest", "go_test"})
_SCOPE_MODES: frozenset[str] = frozenset({"all", "subset"})
_SCOPE_PATTERN_RE = re.compile(r"^[A-Za-z0-9_*?.-]{1,32}$")
_SCOPE_FLAG_RE = re.compile(r"^(?:-race|--cov|--strict-markers|tags:[0-9a-f]{8,16})$")
_HEX_FP_RE = re.compile(r"^[0-9a-f]{16}$")
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_PYTEST_BIN_RE = re.compile(r"^pytest(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_ENV_ASSIGN_CHECK_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _norm_rel_dir(raw: str) -> str | None:
    """将相对目录规范化为 POSIX 形态（根为 '.'），拒绝绝对路径、空串或 '..' 逃逸。"""
    text = str(raw or "").strip().replace("\\", "/")
    if not text or "\x00" in text or text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return None
    parts: list[str] = []
    for seg in text.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            return None
        parts.append(seg)
    return "/".join(parts) if parts else "."


def _dir_fp(norm_dir: str) -> str:
    """仓库根 '.' 对应空串，其余规范相对目录映射为 16 位脱敏指纹。"""
    return "" if norm_dir in ("", ".") else fingerprint(norm_dir)[:16]


def _ancestor_dir_fps(norm_dir: str) -> set[str]:
    """返回指定规范相对目录及其全部祖先目录（含仓库根 ''）的脱敏指纹集合。"""
    fps: set[str] = {""}
    if norm_dir in ("", "."):
        return fps
    parts = norm_dir.split("/")
    for i in range(1, len(parts) + 1):
        fps.add(_dir_fp("/".join(parts[:i])))
    return fps


def sanitize_check_scope(raw: Any) -> dict[str, Any]:
    """清洗并校验脱敏测试作用域元数据，拒绝任意原始路径、非法模式或越界字段。"""
    if not isinstance(raw, dict):
        return {}
    runner = str(raw.get("runner") or "")
    mode = str(raw.get("mode") or "")
    if runner not in _SCOPE_RUNNERS or mode not in _SCOPE_MODES:
        return {}
    out: dict[str, Any] = {"runner": runner, "mode": mode}
    if mode == "all":
        dfp = str(raw.get("dirFp") or "")
        if dfp and not _HEX_FP_RE.fullmatch(dfp):
            return {}
        out["dirFp"] = dfp
        raw_fps = raw.get("dirFps")
        clean_fps: list[str] = []
        if isinstance(raw_fps, list):
            for item in raw_fps[:8]:
                if isinstance(item, str) and (item == "" or _HEX_FP_RE.fullmatch(item)) and item not in clean_fps:
                    clean_fps.append(item)
        if dfp not in clean_fps:
            clean_fps.append(dfp)
        if "" not in clean_fps:
            clean_fps.append("")
        # 优先保留自身目录与仓库根指纹，避免极深目录按字典序截断时丢失关键锚点
        anchors = list(dict.fromkeys([dfp, ""]))
        extras = sorted(fp for fp in clean_fps if fp not in anchors)
        out["dirFps"] = sorted([*anchors, *extras[: max(0, 8 - len(anchors))]])
        if runner == "unittest":
            pat = str(raw.get("pattern") or "")
            if not _SCOPE_PATTERN_RE.fullmatch(pat):
                return {}
            out["pattern"] = pat
    else:
        raw_fps = raw.get("dirFps")
        if not isinstance(raw_fps, list) or not raw_fps:
            return {}
        clean_fps: list[str] = []
        for item in raw_fps[:8]:
            if not isinstance(item, str):
                continue
            if item == "" or _HEX_FP_RE.fullmatch(item):
                if item not in clean_fps:
                    clean_fps.append(item)
        if not clean_fps:
            return {}
        out["dirFps"] = clean_fps
        if runner == "unittest":
            raw_pats = raw.get("patterns")
            if not isinstance(raw_pats, list):
                return {}
            clean_pats = [
                p for p in raw_pats[:8]
                if isinstance(p, str) and p in _UNITTEST_STD_PATTERNS
            ]
            out["patterns"] = list(dict.fromkeys(clean_pats))
    raw_flags = raw.get("flags")
    clean_flags: list[str] = []
    if isinstance(raw_flags, list):
        for fl in raw_flags[:8]:
            if isinstance(fl, str) and _SCOPE_FLAG_RE.fullmatch(fl) and fl not in clean_flags:
                clean_flags.append(fl)
    if clean_flags:
        out["flags"] = sorted(clean_flags)
    return out


def infer_check_scope(command: str) -> dict[str, Any]:
    """从单条可靠测试命令提取脱敏作用域元数据，用于判定全量单测是否为旧版局部失败的严格超集。"""
    norm = normalize_check_command(command)
    if not norm or re.search(r"[;&|\n`]|&&|\|\|", norm):
        return {}
    try:
        tokens = shlex.split(norm)
    except ValueError:
        return {}
    if not tokens:
        return {}
    # 含环境变量赋值或外部修饰符（env/cd 等）的命令语义受上下文影响，保守不参与超集判定
    if _ENV_ASSIGN_CHECK_RE.match(tokens[0]) or tokens[0].lower() in _CMD_MODIFIER_TOKENS:
        return {}

    head_name = Path(tokens[0]).name

    # 1. Python unittest / pytest（python -m unittest ... / python -m pytest ...）
    if _PYTHON_BIN_RE.fullmatch(head_name):
        idx = 1
        while idx < len(tokens) and tokens[idx] in ("-u", "-B"):
            idx += 1
        if idx + 1 >= len(tokens) or tokens[idx] != "-m":
            return {}
        mod = tokens[idx + 1]
        rest = tokens[idx + 2 :]
        if mod == "unittest":
            return _infer_unittest_scope(rest)
        if mod == "pytest":
            return _infer_pytest_scope(rest)
        return {}

    # 2. 直接调用 pytest
    if _PYTEST_BIN_RE.fullmatch(head_name):
        return _infer_pytest_scope(tokens[1:])

    # 3. Go test（go test ...）
    if head_name.lower() in ("go", "go.exe") and len(tokens) >= 2 and tokens[1] == "test":
        return _infer_go_test_scope(tokens[2:])

    return {}


def _infer_unittest_scope(rest: list[str]) -> dict[str, Any]:
    """解析 python -m unittest 的全量 discover 或局部目标作用域。"""
    benign_flags = frozenset({
        "-v", "--verbose", "-q", "--quiet", "-f", "--failfast",
        "-b", "--buffer", "-c", "--catch", "--locals",
    })
    if not rest:
        return sanitize_check_scope({
            "runner": "unittest", "mode": "all", "dirFp": "", "pattern": "test*.py",
        })
    if rest[0] == "discover":
        start_dir = "."
        pattern = "test*.py"
        i = 1
        while i < len(rest):
            tok = rest[i]
            if tok in benign_flags:
                i += 1
            elif tok in ("-s", "--start-directory") and i + 1 < len(rest):
                start_dir = rest[i + 1]
                i += 2
            elif tok.startswith("--start-directory="):
                start_dir = tok.split("=", 1)[1]
                i += 1
            elif tok in ("-p", "--pattern") and i + 1 < len(rest):
                pattern = rest[i + 1]
                i += 2
            elif tok.startswith("--pattern="):
                pattern = tok.split("=", 1)[1]
                i += 1
            elif tok in ("-t", "--top-level-directory") and i + 1 < len(rest):
                top = _norm_rel_dir(rest[i + 1])
                if top is None or top != ".":
                    return {}
                i += 2
            elif tok.startswith("--top-level-directory="):
                top = _norm_rel_dir(tok.split("=", 1)[1])
                if top is None or top != ".":
                    return {}
                i += 1
            else:
                # 出现 -k 过滤或未知参数时保守不判为全量
                return {}
        norm_dir = _norm_rel_dir(start_dir)
        if norm_dir is None or not _SCOPE_PATTERN_RE.fullmatch(pattern):
            return {}
        return sanitize_check_scope({
            "runner": "unittest",
            "mode": "all",
            "dirFp": _dir_fp(norm_dir),
            "dirFps": sorted(_ancestor_dir_fps(norm_dir)),
            "pattern": pattern,
        })

    # 局部目标模式（支持路径写法 tests/test_a.py 与模块写法 tests.test_a[.Class.method]）
    targets: list[str] = []
    has_k_filter = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in benign_flags:
            i += 1
        elif tok == "-k" and i + 1 < len(rest):
            has_k_filter = True
            i += 2
        elif tok.startswith("-k="):
            has_k_filter = True
            i += 1
        elif tok.startswith("-"):
            return {}
        else:
            targets.append(tok)
            i += 1
    if not targets:
        if has_k_filter:
            return sanitize_check_scope({
                "runner": "unittest",
                "mode": "subset",
                "dirFps": [""],
                "patterns": list(_UNITTEST_STD_PATTERNS),
            })
        return sanitize_check_scope({
            "runner": "unittest", "mode": "all", "dirFp": "", "pattern": "test*.py",
        })

    common_dir_fps: set[str] | None = None
    common_patterns: set[str] | None = None
    for tgt in targets:
        raw_t = tgt.strip().replace("\\", "/")
        if not raw_t or raw_t.startswith("/") or re.match(r"^[A-Za-z]:", raw_t) or ".." in raw_t.split("/"):
            return {}
        if "/" in raw_t or raw_t.endswith(".py"):
            parts = [seg for seg in raw_t.split("/") if seg and seg != "."]
            if not parts:
                return {}
            leaf = parts[-1]
            parent_dir = "/".join(parts[:-1]) if len(parts) > 1 else "."
            if not leaf.endswith(".py"):
                leaf = f"{leaf}.py"
        else:
            # 点分模块路径（如 tests.test_hooks 或 tests.test_hooks.TestCls.test_fn）
            segs = [seg for seg in raw_t.split(".") if seg]
            if not segs:
                return {}
            # 识别模块名段（约定第一个测试模块段；若无显式类段则末段即模块）
            mod_idx = len(segs) - 1
            for idx_s, seg in enumerate(segs):
                if seg[0].isupper() and idx_s > 0:
                    mod_idx = idx_s - 1
                    break
            leaf = f"{segs[mod_idx]}.py"
            parent_dir = "/".join(segs[:mod_idx]) if mod_idx > 0 else "."
        norm_parent = _norm_rel_dir(parent_dir)
        if norm_parent is None:
            return {}
        anc = _ancestor_dir_fps(norm_parent)
        matched_pats = {p for p in _UNITTEST_STD_PATTERNS if fnmatch.fnmatchcase(leaf, p)}
        common_dir_fps = anc if common_dir_fps is None else (common_dir_fps & anc)
        common_patterns = matched_pats if common_patterns is None else (common_patterns & matched_pats)
    if not common_dir_fps:
        return {}
    return sanitize_check_scope({
        "runner": "unittest",
        "mode": "subset",
        "dirFps": sorted(common_dir_fps),
        "patterns": [p for p in _UNITTEST_STD_PATTERNS if common_patterns and p in common_patterns],
    })


def _infer_pytest_scope(rest: list[str]) -> dict[str, Any]:
    """解析 pytest 的全量或局部目标作用域。"""
    benign_noarg = frozenset({
        "-v", "-vv", "-vvv", "-q", "-qq", "-s", "-x", "--exitfirst",
        "--verbose", "--quiet", "--no-header", "--no-summary",
    })
    benign_witharg = frozenset({"--tb", "--maxfail", "--color", "--durations", "-r", "-n"})
    filter_flags = frozenset({"-k", "-m", "--lf", "--last-failed", "--ff", "--failed-first", "--sw", "--stepwise"})
    key_flags: set[str] = set()
    targets: list[str] = []
    filtered = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in benign_noarg:
            i += 1
        elif tok in benign_witharg and i + 1 < len(rest):
            i += 2
        elif any(tok.startswith(f"{bf}=") for bf in benign_witharg):
            i += 1
        elif tok == "--strict-markers":
            key_flags.add("--strict-markers")
            i += 1
        elif tok == "--cov" or tok.startswith("--cov="):
            key_flags.add("--cov")
            i += 2 if tok == "--cov" and i + 1 < len(rest) and not rest[i + 1].startswith("-") else 1
        elif tok in filter_flags:
            filtered = True
            i += 2 if tok in ("-k", "-m") and i + 1 < len(rest) else 1
        elif tok.startswith(("-k=", "-m=")):
            filtered = True
            i += 1
        elif tok.startswith("-"):
            return {}
        else:
            targets.append(tok)
            i += 1

    if not targets:
        if filtered:
            return sanitize_check_scope({
                "runner": "pytest", "mode": "subset", "dirFps": [""], "flags": sorted(key_flags),
            })
        return sanitize_check_scope({
            "runner": "pytest", "mode": "all", "dirFp": "", "flags": sorted(key_flags),
        })

    if not filtered and len(targets) == 1 and "::" not in targets[0] and not targets[0].endswith(".py"):
        norm_dir = _norm_rel_dir(targets[0])
        if norm_dir is None:
            return {}
        return sanitize_check_scope({
            "runner": "pytest",
            "mode": "all",
            "dirFp": _dir_fp(norm_dir),
            "dirFps": sorted(_ancestor_dir_fps(norm_dir)),
            "flags": sorted(key_flags),
        })

    common_dir_fps: set[str] | None = None
    for tgt in targets:
        path_part = tgt.split("::", 1)[0].strip().replace("\\", "/")
        if not path_part or path_part.startswith("/") or re.match(r"^[A-Za-z]:", path_part):
            return {}
        if path_part.endswith(".py"):
            parts = [seg for seg in path_part.split("/") if seg and seg != "."]
            parent = "/".join(parts[:-1]) if len(parts) > 1 else "."
        else:
            parent = path_part
        norm_parent = _norm_rel_dir(parent)
        if norm_parent is None:
            return {}
        anc = _ancestor_dir_fps(norm_parent)
        common_dir_fps = anc if common_dir_fps is None else (common_dir_fps & anc)
    if not common_dir_fps:
        return {}
    return sanitize_check_scope({
        "runner": "pytest",
        "mode": "subset",
        "dirFps": sorted(common_dir_fps),
        "flags": sorted(key_flags),
    })


def _infer_go_test_scope(rest: list[str]) -> dict[str, Any]:
    """解析 go test 的全量（./... 或 ./pkg/...）或局部包作用域，严格保留 -race 与 -tags 约束。"""
    benign_noarg = frozenset({"-v", "-json", "-failfast"})
    benign_witharg = frozenset({"-count", "-timeout", "-parallel", "-p", "-cpu"})
    filter_noarg = frozenset({"-short"})
    filter_witharg = frozenset({"-run", "-skip", "-bench", "-fuzz"})
    key_flags: set[str] = set()
    targets: list[str] = []
    filtered = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in benign_noarg:
            i += 1
        elif tok in benign_witharg and i + 1 < len(rest):
            i += 2
        elif any(tok.startswith(f"{bf}=") for bf in benign_witharg):
            i += 1
        elif tok == "-race":
            key_flags.add("-race")
            i += 1
        elif tok == "-tags" and i + 1 < len(rest):
            tag_norm = ",".join(sorted(t for t in re.split(r"[\s,]+", rest[i + 1].strip()) if t))
            if tag_norm:
                key_flags.add(f"tags:{fingerprint(tag_norm)[:12]}")
            i += 2
        elif tok.startswith("-tags="):
            tag_norm = ",".join(sorted(t for t in re.split(r"[\s,]+", tok.split("=", 1)[1].strip()) if t))
            if tag_norm:
                key_flags.add(f"tags:{fingerprint(tag_norm)[:12]}")
            i += 1
        elif tok in filter_noarg:
            filtered = True
            i += 1
        elif tok in filter_witharg and i + 1 < len(rest):
            filtered = True
            i += 2
        elif any(tok.startswith(f"{ff}=") for ff in filter_witharg):
            filtered = True
            i += 1
        elif tok.startswith("-"):
            return {}
        else:
            targets.append(tok)
            i += 1

    if not targets:
        return {}
    if not filtered and len(targets) == 1:
        t0 = targets[0].strip().replace("\\", "/")
        if t0 == "./..." or t0 == "...":
            return sanitize_check_scope({
                "runner": "go_test", "mode": "all", "dirFp": "", "flags": sorted(key_flags),
            })
        if t0.endswith("/..."):
            base = _norm_rel_dir(t0[:-4])
            if base is None:
                return {}
            return sanitize_check_scope({
                "runner": "go_test",
                "mode": "all",
                "dirFp": _dir_fp(base),
                "dirFps": sorted(_ancestor_dir_fps(base)),
                "flags": sorted(key_flags),
            })

    common_dir_fps: set[str] | None = None
    for tgt in targets:
        raw_t = tgt.strip().replace("\\", "/")
        if raw_t == "./..." or raw_t == "...":
            anc = {""}
        else:
            trimmed = raw_t[:-4] if raw_t.endswith("/...") else raw_t
            norm_dir = _norm_rel_dir(trimmed)
            if norm_dir is None:
                return {}
            anc = _ancestor_dir_fps(norm_dir)
        common_dir_fps = anc if common_dir_fps is None else (common_dir_fps & anc)
    if not common_dir_fps:
        return {}
    return sanitize_check_scope({
        "runner": "go_test",
        "mode": "subset",
        "dirFps": sorted(common_dir_fps),
        "flags": sorted(key_flags),
    })


def _scope_supersedes(sup: dict[str, Any], sub: dict[str, Any]) -> bool:
    """判定当前版本已真实通过的全量检查作用域 sup 是否严格覆盖更早版本的局部或子目录检查 sub。"""
    if not isinstance(sup, dict) or not isinstance(sub, dict):
        return False
    if sup.get("mode") != "all" or sub.get("mode") not in ("subset", "all"):
        return False
    runner = sup.get("runner")
    if runner not in _SCOPE_RUNNERS or runner != sub.get("runner"):
        return False
    sup_dir = str(sup.get("dirFp") or "")
    sub_dirs = sub.get("dirFps")
    if not isinstance(sub_dirs, list) or sup_dir not in sub_dirs:
        return False
    if runner == "unittest":
        sup_pat = str(sup.get("pattern") or "")
        if sub.get("mode") == "all":
            sub_pat = str(sub.get("pattern") or "")
            if sup_pat != sub_pat and not (sup_pat == "test*.py" and sub_pat == "test_*.py"):
                return False
        else:
            sub_pats = sub.get("patterns")
            if not isinstance(sub_pats, list) or sup_pat not in sub_pats:
                return False
    sup_flags = set(sup.get("flags") or ())
    sub_flags = set(sub.get("flags") or ())
    # Go 构建标签支持否定条件（如 //go:build !integration），非单调超集，必须精确相等；
    # 其余单调加强标志（-race/--cov/--strict-markers）要求原失败标志被全量检查覆盖。
    sup_tags = {fl for fl in sup_flags if fl.startswith("tags:")}
    sub_tags = {fl for fl in sub_flags if fl.startswith("tags:")}
    if sup_tags != sub_tags:
        return False
    sup_mono = sup_flags - sup_tags
    sub_mono = sub_flags - sub_tags
    if not sub_mono.issubset(sup_mono):
        return False
    return True


def required_commands(config: dict) -> list[str]:
    # 必需检查与实际执行命令走同一规范化，`npm test >/dev/null` 与 `npm test` 视为同一检查项
    explicit: list[str] = []
    for raw_cmd in config.get("requiredChecks") or []:
        norm = normalize_check_command(str(raw_cmd))
        if not norm:
            continue
        sp = split_chain(norm)
        explicit.append(" && ".join(sp) if len(sp) > 1 else norm)
    if explicit:
        return list(dict.fromkeys(explicit))
    legacy = normalize_check_command(config.get("deliveryTestCmd") or "")
    if not legacy:
        return []
    parts = split_chain(legacy)
    if not parts:
        return [legacy]
    if _has_context_segment(parts):
        # 含 cd/export 等上下文前置段的链条必须作为整体必需检查，与 resolve_command_targets 保持同一规范化格式
        return [" && ".join(parts)]
    return list(dict.fromkeys(parts))


def delivery_manifest_commands(config: dict | None) -> list[str]:
    """只读提取本地 .agents/pilot-checks.json 声明的规范化交付检查命令（仅用于事后被动识别，绝不扩大执行权限）。"""
    if not isinstance(config, dict):
        return []
    meta = config.get("_configMeta")
    manifest = meta.get("deliveryManifest") if isinstance(meta, dict) else None
    if not isinstance(manifest, dict) or not manifest:
        return []
    out: list[str] = []
    for cmd_str in list(manifest.values())[:32]:
        norm = normalize_check_command(str(cmd_str or ""))
        if norm and norm not in out:
            out.append(norm)
    return out


def _resolve_next_blind_review_scope(
    session: dict[str, Any], config: dict[str, Any]
) -> tuple[bool, str]:
    """计算待落盘的 postPlanBlindReview 与来源：有路径时尊重实时值，缺路径时不抹去已知工作区设置。"""
    meta = config.get("_configMeta") if isinstance(config.get("_configMeta"), dict) else {}
    prev_sc = session.get("scopeConfig") if isinstance(session.get("scopeConfig"), dict) else {}
    prev_val = prev_sc.get("postPlanBlindReview")
    prev_src = str(prev_sc.get("postPlanBlindReviewSource") or "")
    new_val = bool(config.get("postPlanBlindReview"))
    raw_src = str(meta.get("postPlanBlindReviewSource") or "")
    new_src = raw_src if raw_src in ("workspace", "global", "default") else "default"
    if meta.get("workspaceLoaded"):
        return new_val, new_src
    if prev_src == "workspace" and isinstance(prev_val, bool):
        return prev_val, "workspace"
    if prev_src == "" and prev_val is True:
        return True, ""
    return new_val, new_src


def sync_requirements(session: dict, config: dict) -> None:
    req_cmds = required_commands(config)
    session["requiredChecks"] = {identity(cmd): command_label(cmd) for cmd in req_cmds}
    meta = config.get("_configMeta") if isinstance(config, dict) else None
    if isinstance(meta, dict):
        from hooks.guards import is_lock_safe_command  # noqa: PLC0415

        dev_mode = str(meta.get("effectiveCheckMode") or "none")
        dev_source = str(meta.get("effectiveCheckSource") or "default")
        manifest = meta.get("deliveryManifest") if isinstance(meta.get("deliveryManifest"), dict) else {}
        delivery_checks: dict[str, dict[str, Any]] = {}
        if manifest:
            for tag, cmd_str in list(manifest.items())[:32]:
                norm = normalize_check_command(str(cmd_str))
                if not norm:
                    continue
                k = identity(norm)
                delivery_checks[k] = {
                    "tag": str(tag)[:48],
                    "label": command_label(norm),
                    "semKey": semantic_identity(norm),
                    "authorized": bool(is_lock_safe_command(norm, config)),
                }
            dlv_source = "pilot-checks.json"
        else:
            for cmd in req_cmds:
                k = identity(cmd)
                delivery_checks[k] = {
                    "tag": command_label(cmd)[:48],
                    "label": command_label(cmd),
                    "semKey": semantic_identity(cmd),
                    "authorized": bool(is_lock_safe_command(cmd, config)),
                }
            dlv_source = dev_source if req_cmds else "default"
        has_ci = bool(meta.get("hasCiWorkflow"))
        has_pkg = bool(meta.get("hasPackageScript"))
        if has_ci and has_pkg:
            rel_source = "ci.yml+package.py"
        elif has_ci:
            rel_source = "ci.yml"
        elif has_pkg:
            rel_source = "package.py"
        else:
            rel_source = "default"
        required_sem_keys: dict[str, str] = {}
        for cmd in req_cmds[:32]:
            rk = identity(cmd)
            sk = semantic_identity(cmd)
            if rk and sk:
                required_sem_keys[rk] = sk
        br_val, br_src = _resolve_next_blind_review_scope(session, config)
        next_scope_cfg: dict[str, Any] = {
            "devMode": dev_mode,
            "devSource": dev_source,
            "deliverySource": dlv_source,
            "deliveryChecks": delivery_checks,
            "requiredSemKeys": required_sem_keys,
            "releaseSource": rel_source,
            "postPlanBlindReview": br_val,
        }
        if br_src:
            next_scope_cfg["postPlanBlindReviewSource"] = br_src
        session["scopeConfig"] = next_scope_cfg


def sync_blind_review_config(session: dict[str, Any], config: dict[str, Any] | None) -> bool:
    """将当前实时合并的 postPlanBlindReview 及其来源同步至 session.scopeConfig（缺路径时不抹去已知工作区配置）。"""
    if not isinstance(session, dict) or not isinstance(config, dict):
        return False
    meta = config.get("_configMeta")
    if not isinstance(meta, dict):
        return False
    sc = session.get("scopeConfig")
    if not isinstance(sc, dict):
        sc = session["scopeConfig"] = {}
    new_val, new_src = _resolve_next_blind_review_scope(session, config)
    prev_val = sc.get("postPlanBlindReview")
    prev_src = str(sc.get("postPlanBlindReviewSource") or "")
    if prev_val is new_val and prev_src == new_src:
        return False
    sc["postPlanBlindReview"] = new_val
    if new_src:
        sc["postPlanBlindReviewSource"] = new_src
    else:
        sc.pop("postPlanBlindReviewSource", None)
    return True


def record_release_input_change(session: dict[str, Any], label: str) -> bool:
    """记录脱敏发布输入文件变动（如 LICENSE、install.sh、ci.yml），仅影响发布层证据新鲜度。"""
    clean = str(label or "").strip()[:80]
    if not clean:
        return False
    items = list(session.get("releaseInputsChanged") or [])
    changed = False
    if clean not in items:
        items.append(clean)
        session["releaseInputsChanged"] = items[-32:]
        changed = True
    ev = session.get("releaseEvidence")
    if isinstance(ev, dict) and ev.get("status") == "passed":
        ev["staleByInputs"] = True
        changed = True
    return changed


def edited(session: dict, config: dict, *, mark_turn_edited: bool = True) -> None:
    prev_rev = int(session.get("revision") or 0)
    rt = session.get("releaseTarget")
    if isinstance(rt, dict) and rt and type(rt.get("revision")) is not int:
        rt["revision"] = prev_rev
    session["revision"] = prev_rev + 1
    sync_requirements(session, config)
    was_self_dirty = bool(
        session.get("dirtySinceLastTest")
        or (session.get("sessionDirtySinceLastTest") and not session.get("sessionExternalOnlyDirty"))
    )
    session["sessionDirtySinceLastTest"] = True
    if mark_turn_edited:
        session["turnSourceEdited"] = True
        session["dirtySinceLastTest"] = True
        session["sessionExternalOnlyDirty"] = False
    elif not was_self_dirty:
        # 仅因外部工作树变更导致旧证据失效且本会话此前并无未验源码修改，不污染后续 /compact 延续门禁
        session["sessionExternalOnlyDirty"] = True
    session["lastTestPassed"] = session["sessionLastTestPassed"] = None
    session["lastUnknownGapKey"] = ""


def _attach_tree_meta(row: dict[str, Any], tree: dict[str, Any] | None, *, clear: bool = False) -> None:
    """把脱敏工作树摘要元数据写入检查行；clear=True 时先清除旧字段。"""
    if clear:
        for k in ("treeDigest", "treeScope", "treeStatus", "treeCheckedAt"):
            row.pop(k, None)
    clean = compact_snapshot(tree)
    if not clean:
        return
    if clean.get("status"):
        row["treeStatus"] = clean["status"]
    if clean.get("scopeId"):
        row["treeScope"] = clean["scopeId"]
    if clean.get("digest"):
        row["treeDigest"] = clean["digest"]
    if type(clean.get("checkedAt")) is int:
        row["treeCheckedAt"] = clean["checkedAt"]


def has_worktree_baseline(session: dict[str, Any]) -> bool:
    """判断会话是否已建立可核验的工作树基线（会话级 worktree 或当前版本任一 passed 项已绑定工作树字段）。"""
    prev_wt = session.get("worktree")
    if isinstance(prev_wt, dict) and (
        prev_wt.get("status") in ("ok", "truncated", "unreadable", "unstable")
        or prev_wt.get("kind") in ("git", "files")
        or bool(prev_wt.get("scopeId"))
    ):
        return True
    rev = int(session.get("revision") or 0)
    for entry in (session.get("checks") or {}).values():
        if not isinstance(entry, dict):
            continue
        if entry.get("status") != "passed" or entry.get("revision") != rev:
            continue
        if entry.get("treeScope") or entry.get("treeDigest") or entry.get("treeStatus"):
            return True
    return False


def _merge_unverified_worktree(
    prev_wt: dict[str, Any],
    status: str,
    reason: str,
    *,
    scope_id: str = "",
    kind: str = "",
    checked_at: Any = None,
) -> dict[str, Any]:
    """构造未核实状态的工作树摘要；新快照缺失 kind/scopeId 时保留既有基线标识。"""
    raw: dict[str, Any] = {"status": status, "reason": reason[:48]}
    eff_kind = kind or str(prev_wt.get("kind") or "")
    if eff_kind in ("git", "files"):
        raw["kind"] = eff_kind
    eff_scope = scope_id or str(prev_wt.get("scopeId") or "")
    if eff_scope:
        raw["scopeId"] = eff_scope
    if type(checked_at) is int and checked_at >= 0:
        raw["checkedAt"] = checked_at
    return compact_snapshot(raw)


def apply_worktree_check(
    session: dict[str, Any],
    config: dict[str, Any],
    snap: dict[str, Any] | None,
    *,
    mark_turn_edited: bool = True,
    detect_baseline_mutation: bool = False,
    fail_closed_on_unverified: bool = False,
) -> bool:
    """按最新工作树摘要核对当前版本的通过记录：变化则推进 revision 标为 stale，异常/失根/变作用域则标为未核实 unknown。

    当 mark_turn_edited=False（如跨回合外部变更对齐或纯只读回合 Stop）时，仅失效旧版本通过记录与盲审、
    更新工作树基线并置 sessionDirtySinceLastTest，绝不把当前回合误标为 turnSourceEdited/dirtySinceLastTest。
    当 detect_baseline_mutation=True（本轮存在非只读命令或可写子代理）时：
    - 若当前版本尚无 passed 检查且同作用域工作树摘要相对既有基线变化，判定为本轮源码变更；
    - 若发生作用域变更，或终态核验（fail_closed_on_unverified=True，如 Stop）遇未核实快照，无论当前版本是否仍有
      历史 passed 检查，均按 fail-closed 标记本轮待验证源码变更（保留既有 passed 项 unknown 投影与原基线 scopeId）；
    - 非终态（fail_closed_on_unverified=False）遇未核实快照时，保护既有可信 ok 基线 digest 不被擦除。
    """
    if not isinstance(snap, dict):
        return False
    st = str(snap.get("status") or "")
    if st not in ("ok", "truncated", "unreadable", "unstable", "none"):
        return False
    rev = int(session.get("revision") or 0)
    checks = session.get("checks") or {}
    prev_wt = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
    has_cur_pass_any = any(
        isinstance(e, dict) and e.get("status") == "passed" and e.get("revision") == rev
        for e in checks.values()
    )
    preserve_baseline_for_mutation = bool(
        detect_baseline_mutation
        and not fail_closed_on_unverified
        and prev_wt.get("status") == "ok"
        and bool(prev_wt.get("digest"))
    )
    unverified_mutation_fail_closed = bool(
        detect_baseline_mutation
        and mark_turn_edited
        and fail_closed_on_unverified
        and has_worktree_baseline(session)
    )
    changed = False
    newly_downgraded = False
    was_turn_dirty = bool(session.get("turnSourceEdited") and session.get("dirtySinceLastTest"))

    def _mark_turn_dirty_for_unverified_mutation(reason_text: str) -> bool:
        """幂等标记本轮未验证源码变更：仅首次变脏、有新降级或盲审新失效时重置刹车 3 与 unknown 缺口缓存。"""
        nonlocal changed
        newly_dirty = not (session.get("turnSourceEdited") and session.get("dirtySinceLastTest"))
        review_was_passed = bool(
            isinstance(session.get("blindReview"), dict) and session["blindReview"].get("status") == "passed"
        )
        if newly_dirty:
            session["turnSourceEdited"] = True
            session["dirtySinceLastTest"] = True
            session["sessionDirtySinceLastTest"] = True
            session["sessionExternalOnlyDirty"] = False
            changed = True
        invalidate_blind_review(session, reason=reason_text)
        if review_was_passed:
            changed = True
        if newly_dirty or newly_downgraded or review_was_passed:
            session["lastStopActionCount"] = -1
            session["lastUnknownGapKey"] = ""
            changed = True
        if changed:
            session["lastTestPassed"] = verdict(session)
        return changed

    def _fail_closed_without_cur_pass(reason_text: str) -> bool:
        """无当前 passed 检查时的幂等 fail-closed 处理：仅首次变脏时推进 revision 与重置刹车 3，防止连续无进展 Stop 虚增版本击穿刹车。"""
        nonlocal changed
        if not was_turn_dirty:
            edited(session, config, mark_turn_edited=True)
            invalidate_blind_review(session, reason=reason_text)
            session["lastStopActionCount"] = -1
            return True
        review_was_passed = bool(
            isinstance(session.get("blindReview"), dict) and session["blindReview"].get("status") == "passed"
        )
        if review_was_passed:
            invalidate_blind_review(session, reason=reason_text)
            changed = True
        return changed

    if st == "none":
        # 纯合成无文件测试（从未建立工作树基线）保持兼容，不强制降级
        if not has_worktree_baseline(session):
            return False
        reason = str(snap.get("reason") or "no_root")[:48]
        for entry in checks.values():
            if not isinstance(entry, dict):
                continue
            if entry.get("status") != "passed" or entry.get("revision") != rev:
                continue
            if entry.get("treeStatus") != "unreadable" or entry.get("reason") != reason:
                if str(entry.get("treeStatus") or "") in ("", "ok"):
                    newly_downgraded = True
                entry["treeStatus"] = "unreadable"
                entry["reason"] = reason
                changed = True
        if unverified_mutation_fail_closed and not has_cur_pass_any:
            return _fail_closed_without_cur_pass(reason)
        if not preserve_baseline_for_mutation:
            merged = _merge_unverified_worktree(prev_wt, "unreadable", reason, checked_at=snap.get("checkedAt"))
            if merged and session.get("worktree") != merged:
                session["worktree"] = merged
                changed = True
        if unverified_mutation_fail_closed:
            return _mark_turn_dirty_for_unverified_mutation(reason)
        if newly_downgraded and mark_turn_edited:
            session["lastStopActionCount"] = -1
        if changed:
            session["lastTestPassed"] = verdict(session)
        return changed

    clean = compact_snapshot(snap)
    if not clean:
        return False
    scope_id = clean.get("scopeId") or ""

    if st != "ok":
        if st == "truncated":
            bump_evidence_stat(session, "worktreeOverflows")
            changed = True
        reason = clean.get("reason") or st
        prev_scope_u = str(prev_wt.get("scopeId") or "")
        scope_mismatch_u = bool(prev_scope_u and scope_id and prev_scope_u != scope_id)
        eff_reason_u = "scope_changed" if scope_mismatch_u else reason
        for entry in checks.values():
            if not isinstance(entry, dict):
                continue
            if entry.get("status") != "passed" or entry.get("revision") != rev:
                continue
            e_scope = str(entry.get("treeScope") or "")
            if e_scope and scope_id and e_scope != scope_id:
                target_st, target_reason = "unreadable", "scope_changed"
            else:
                target_st, target_reason = st, reason
            if entry.get("treeStatus") != target_st or entry.get("reason") != target_reason:
                if str(entry.get("treeStatus") or "") in ("", "ok"):
                    newly_downgraded = True
                entry["treeStatus"] = target_st
                entry["reason"] = target_reason
                changed = True
        if unverified_mutation_fail_closed and not has_cur_pass_any:
            return _fail_closed_without_cur_pass(eff_reason_u)
        if not preserve_baseline_for_mutation:
            # 非 ok 快照携带不同 scopeId 时保留原基线 scopeId，避免覆写基线作用域
            merged = _merge_unverified_worktree(
                prev_wt,
                st,
                eff_reason_u,
                scope_id="" if scope_mismatch_u else scope_id,
                kind=str(clean.get("kind") or ""),
                checked_at=clean.get("checkedAt"),
            )
            if merged and session.get("worktree") != merged:
                session["worktree"] = merged
                changed = True
        if unverified_mutation_fail_closed:
            return _mark_turn_dirty_for_unverified_mutation(eff_reason_u)
        if newly_downgraded and mark_turn_edited:
            session["lastStopActionCount"] = -1
        if changed:
            session["lastTestPassed"] = verdict(session)
        return changed

    digest = clean.get("digest") or ""
    stale_detected = False
    scope_changed = False
    has_cur_pass = False
    # 仅当当前版本存在未可信绑定到同作用域且同摘要（treeStatus=ok、exitCode=0）的 passed 项时，
    # 才回退用旧 session.worktree 摘要兜底判 stale，避免旧基线推翻已绑定当前内容的延迟补证通过项。
    has_unbound_cur_pass = False
    for entry in checks.values():
        if not isinstance(entry, dict):
            continue
        if entry.get("status") != "passed" or entry.get("revision") != rev:
            continue
        has_cur_pass = True
        e_status = str(entry.get("treeStatus") or "")
        e_scope = str(entry.get("treeScope") or "")
        e_digest = str(entry.get("treeDigest") or "")
        if e_scope and scope_id and e_scope != scope_id:
            scope_changed = True
            if entry.get("treeStatus") != "unreadable" or entry.get("reason") != "scope_changed":
                if str(entry.get("treeStatus") or "") in ("", "ok"):
                    newly_downgraded = True
                entry["treeStatus"] = "unreadable"
                entry["reason"] = "scope_changed"
                changed = True
            continue
        if e_digest and digest and e_digest != digest:
            stale_detected = True
        if not (
            e_status == "ok"
            and bool(e_scope)
            and e_scope == scope_id
            and bool(e_digest)
            and e_digest == digest
            and type(entry.get("exitCode")) is int
            and entry.get("exitCode") == 0
        ):
            has_unbound_cur_pass = True

    prev_scope = str(prev_wt.get("scopeId") or "")
    br = session.get("blindReview")
    has_cur_passed_review = bool(
        isinstance(br, dict)
        and br.get("status") == "passed"
        and int(br.get("revision") or 0) == rev
    )
    if (has_cur_pass or has_cur_passed_review or detect_baseline_mutation) and prev_scope and scope_id and prev_scope != scope_id:
        scope_changed = True
        for entry in checks.values():
            if not isinstance(entry, dict):
                continue
            if entry.get("status") != "passed" or entry.get("revision") != rev:
                continue
            e_scope = str(entry.get("treeScope") or "")
            if e_scope and e_scope != prev_scope:
                continue
            if entry.get("treeStatus") != "unreadable" or entry.get("reason") != "scope_changed":
                if str(entry.get("treeStatus") or "") in ("", "ok"):
                    newly_downgraded = True
                entry["treeStatus"] = "unreadable"
                entry["reason"] = "scope_changed"
                changed = True
        if has_cur_passed_review:
            invalidate_blind_review(session, reason="scope_changed")
            newly_downgraded = True
            changed = True
    elif (
        not stale_detected
        and (has_unbound_cur_pass or has_cur_passed_review or (detect_baseline_mutation and not has_cur_pass))
        and prev_wt.get("status") == "ok"
        and prev_scope == scope_id
        and prev_wt.get("digest")
        and prev_wt.get("digest") != digest
    ):
        stale_detected = True

    if stale_detected:
        edited(session, config, mark_turn_edited=mark_turn_edited)
        invalidate_blind_review(session, reason="worktree_changed")
        if mark_turn_edited:
            session["lastStopActionCount"] = -1
        if not scope_changed or prev_scope in ("", scope_id):
            session["worktree"] = clean
        return True

    if scope_changed:
        # 作用域变化时不覆写原有基线 worktree，仅将当前受影响通过项降级为未核实；
        # 若处于本轮写操作核验上下文（含 prev_wt 缺 scopeId 仅由 entry.treeScope 触发），统一走幂等 fail-closed
        if detect_baseline_mutation and mark_turn_edited:
            if not has_cur_pass:
                return _fail_closed_without_cur_pass("scope_changed")
            return _mark_turn_dirty_for_unverified_mutation("scope_changed")
        if newly_downgraded and mark_turn_edited:
            session["lastStopActionCount"] = -1
        if changed:
            session["lastTestPassed"] = verdict(session)
        return changed

    if (
        prev_wt.get("status") != clean.get("status")
        or prev_scope != scope_id
        or prev_wt.get("digest") != digest
        or prev_wt.get("kind") != clean.get("kind")
    ):
        session["worktree"] = clean
        changed = True
    return changed


def snapshot(session: dict) -> list[dict[str, Any]]:
    """Use the same projection for the gate, reports and user interfaces."""
    rev = session["revision"]
    required = session["requiredChecks"]
    truncated = bool(session.get("evidenceTruncated"))
    # 收集当前版本已真实可信通过的全量测试作用域，仅用于消解更早版本的非必需同运行器局部 priorFailure
    cur_superset_scopes: list[dict[str, Any]] = []
    for entry in (session.get("checks") or {}).values():
        if not isinstance(entry, dict):
            continue
        if (
            entry.get("revision") == rev
            and entry.get("status") == "passed"
            and entry.get("exitCode") == 0
            and str(entry.get("treeStatus") or "") in ("", "ok")
        ):
            scope = sanitize_check_scope(entry.get("checkScope"))
            if scope.get("mode") == "all":
                cur_superset_scopes.append(scope)
    rows = []
    for key in dict.fromkeys([*required, *session["checks"]]):
        entry = session["checks"].get(key)
        if not entry:
            rows.append({"name": required[key], "status": "untested", "required": True,
                         "revision": None, "exitCode": None, "blocking": True})
            continue
        status = entry["status"] if entry["revision"] == rev else "stale"
        # 缺乏明确退出码 0 的历史 passed 记录仍可读，但再用于交付投影时降级为 unknown 需补证
        legacy_unverified = (
            entry["status"] == "passed"
            and entry.get("exitCode") is None
            and status == "passed"
        )
        if legacy_unverified:
            status = "unknown"
        tree_status = str(entry.get("treeStatus") or "")
        tree_unverified = (
            entry["status"] == "passed"
            and status == "passed"
            and bool(tree_status)
            and tree_status != "ok"
        )
        if tree_unverified:
            status = "unknown"
        # 更早版本的非必需局部失败项，若被当前版本已真实通过的同运行器严格全量测试覆盖，则不再永久阻塞
        superseded_prior_fail = False
        if (
            status == "stale"
            and entry["status"] == "failed"
            and key not in required
            and type(entry.get("revision")) is int
            and entry["revision"] < rev
            and cur_superset_scopes
        ):
            sub_scope = sanitize_check_scope(entry.get("checkScope"))
            if sub_scope and any(_scope_supersedes(sup, sub_scope) for sup in cur_superset_scopes):
                superseded_prior_fail = True
        # 仅安全降级/截断产生的硬阻塞 unknown 跨版本延续阻塞；旧版本普通非必需 unknown 仅保留可见 stale 记录
        hard_block = entry["status"] == "unknown" and (bool(entry.get("hardBlock")) or truncated)
        if status == "stale":
            needs_rerun = (entry["status"] == "failed" and not superseded_prior_fail) or hard_block
        else:
            needs_rerun = entry["status"] in ("failed", "unknown") or legacy_unverified or tree_unverified
        row_item: dict[str, Any] = {
            "name": entry["name"], "status": status, "revision": entry["revision"],
            "exitCode": entry.get("exitCode"), "required": key in required,
            "priorFailure": status == "stale" and entry["status"] == "failed" and not superseded_prior_fail,
            "blocking": status != "passed" and (key in required or needs_rerun),
        }
        if superseded_prior_fail:
            row_item["superseded"] = True
        if entry.get("source"):
            row_item["source"] = str(entry["source"])[:32]
        if entry.get("reason"):
            row_item["reason"] = str(entry["reason"])[:48]
        elif tree_unverified:
            row_item["reason"] = tree_status[:48]
        if entry.get("treeScope"):
            row_item["treeScope"] = str(entry["treeScope"])[:32]
        if type(entry.get("treeCheckedAt")) is int:
            row_item["treeCheckedAt"] = entry["treeCheckedAt"]
        if type(entry.get("checkedAt")) is int:
            row_item["checkedAt"] = entry["checkedAt"]
        elif type(entry.get("treeCheckedAt")) is int:
            row_item["checkedAt"] = entry["treeCheckedAt"]
        if legacy_unverified:
            row_item["legacyUnverified"] = True
        rows.append(row_item)
    if session.get("checksOverflow"):
        rows.append({"name": "校验记录达到上限，请新建会话复核", "status": "unknown",
                     "required": True, "revision": rev, "exitCode": None, "blocking": True})
    return rows


def verdict(session: dict) -> bool | None:
    rows = snapshot(session)
    if any(r["status"] == "failed" for r in rows):
        return False
    if any(r["blocking"] for r in rows) or not any(r["status"] == "passed" for r in rows):
        return None
    stop_sum = session.get("stopSummary") if isinstance(session.get("stopSummary"), dict) else {}
    if str(stop_sum.get("reason") or "") in (
        "duration_budget_exceeded",
        "token_budget_exceeded",
        "preflight_budget_exhausted",
        "wait_limit_exceeded",
        "max_retries_reached",
    ):
        return None
    return True


def current_review_target_digest(session: dict[str, Any]) -> str:
    """计算当前源码版本与工作树/跨轮稳定修改文件对应的脱敏目标摘要，用于绑定盲审对象。"""
    rev = int(session.get("revision") or 0)
    wt = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
    wt_digest = str(wt.get("digest") or "") if wt.get("status") == "ok" else ""
    wt_scope = str(wt.get("scopeId") or "")
    # 合并会话级与本轮级文件集合：避免跨轮用户补充消息清空 editedSourceFiles 导致同一工作树目标摘要漂移
    merged_files = {
        str(p)
        for p in (
            list(session.get("sessionEditedFiles") or [])
            + list(session.get("editedSourceFiles") or [])
        )
        if isinstance(p, str) and p
    }
    edited_files = sorted(merged_files)
    hidden = bool(session.get("hasHiddenEdits"))
    raw = f"r{rev}|wt={wt_scope}:{wt_digest}|files={'|'.join(edited_files)}|hidden={int(hidden)}"
    return fingerprint(raw)[:16]


_SAFE_ISSUE_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{1,28}#[0-9a-f]{6,16}$")


def classify_review_issue_token(raw_item: Any) -> str:
    """将审查问题项压缩为固定类别 + 单向脱敏指纹（category#hex8），绝不落盘任何问题原文。"""
    text = str(raw_item or "").strip()
    if not text:
        return ""
    if _SAFE_ISSUE_TOKEN_RE.fullmatch(text):
        return text
    lower = text.lower()
    if any(k in lower for k in ("assert", "skip", "断言", "跳过", "测试削弱")):
        cat = "assertion_weakening"
    elif any(k in lower for k in ("regress", "回退", "回归", "破坏")):
        cat = "regression_risk"
    elif any(k in lower for k in ("edge", "bound", "边界", "空值", "异常")):
        cat = "boundary_gap"
    elif any(k in lower for k in ("plan", "计划", "遗漏", "缺失")):
        cat = "plan_gap"
    elif any(k in lower for k in ("secret", "privacy", "perm", "auth", "安全", "权限", "隐私", "凭据")):
        cat = "security_privacy"
    else:
        cat = "general_issue"
    return f"{cat}#{fingerprint(text)[:8]}"


def compact_blind_review(raw: Any) -> dict[str, Any]:
    """净化可安全落盘的脱敏盲审绑定记录（绝不含源码正文、问题原文、原始对话或敏感凭据）。"""
    if not isinstance(raw, dict) or not raw:
        return {}
    status = str(raw.get("status") or "")
    if status not in BLIND_REVIEW_STATUSES:
        return {}
    purpose = str(raw.get("purpose") or "unknown")
    if purpose not in BLIND_REVIEW_PURPOSES:
        purpose = "unknown"
    conclusion = str(raw.get("conclusion") or "none")
    if conclusion not in BLIND_REVIEW_CONCLUSIONS:
        conclusion = "none"
    rev = raw.get("revision")
    rev_int = rev if type(rev) is int and rev >= 0 else 0
    unresolved = raw.get("unresolvedCount")
    unresolved_int = unresolved if type(unresolved) is int and unresolved >= 0 else 0
    raw_summary = raw.get("unresolvedSummary")
    summary: list[str] = []
    if isinstance(raw_summary, list):
        for item in raw_summary[:5]:
            tok = classify_review_issue_token(item)
            if tok and tok not in summary:
                summary.append(tok)
    out: dict[str, Any] = {
        "planId": str(raw.get("planId") or "")[:32],
        "revision": rev_int,
        "targetDigest": str(raw.get("targetDigest") or "")[:32],
        "purpose": purpose,
        "agentType": str(raw.get("agentType") or "")[:32],
        "status": status,
        "conclusion": conclusion,
        "unresolvedCount": unresolved_int,
        "unresolvedSummary": summary,
    }
    checked_at = raw.get("checkedAt")
    if type(checked_at) is int and checked_at >= 0:
        out["checkedAt"] = checked_at
    seq = raw.get("seq")
    if type(seq) is int and seq >= 0:
        out["seq"] = seq
    call_key = str(raw.get("callKey") or "")[:64]
    if call_key:
        out["callKey"] = call_key
    task_fp = str(raw.get("taskFp") or "")[:32]
    if task_fp:
        out["taskFp"] = task_fp
    if raw.get("legacy") is True:
        out["legacy"] = True
    reason = str(raw.get("reason") or "")[:48]
    if reason:
        out["reason"] = reason
    sub_id = raw.get("subagentId")
    if isinstance(sub_id, str) and sub_id.strip():
        out["subagentId"] = sub_id.strip()[:128]
    l_step = raw.get("launchStep")
    if type(l_step) is int and l_step >= 0:
        out["launchStep"] = l_step
    return out


def invalidate_blind_review(session: dict[str, Any], reason: str = "edited") -> None:
    """源码编辑、工作树变化或新计划切换时，使旧盲审记录失效（标为 stale 并保留历史痕迹）。"""
    session["postPlanReviewDone"] = False
    session["postPlanReviewPrompted"] = False
    raw = session.get("blindReview")
    if isinstance(raw, dict) and raw:
        clean = compact_blind_review(raw)
        if clean:
            if clean["status"] in ("passed", "needs_human_review", "blocked"):
                clean["status"] = "stale"
                clean["reason"] = str(reason)[:48]
            session["blindReview"] = clean


def has_active_pending_blind_review(session: dict[str, Any]) -> bool:
    """判断是否存在绑定当前计划与当前修订的在途盲审（待单次许可 / postSeen 待补查 / 已启动待回传）。"""
    cur_plan_id = str(session.get("planId") or "")
    cur_rev = int(session.get("revision") or 0)
    pbr = session.get("pendingBlindReviews")
    if not isinstance(pbr, dict) or not pbr:
        return False
    for pv in pbr.values():
        if not isinstance(pv, dict):
            continue
        if pv.get("purpose") != "blind_review":
            continue
        pv_plan = str(pv.get("planId") or "")
        if cur_plan_id:
            if pv_plan != cur_plan_id:
                continue
        elif pv_plan:
            continue
        pv_rev = pv.get("revision")
        if type(pv_rev) is not int or pv_rev != cur_rev:
            continue
        # 已标记 launched=True 时须持有有效 subagentId；其余对应 postSeen 待补查或 PreToolUse 待单次许可
        if pv.get("launched") is True and not str(pv.get("subagentId") or "").strip():
            continue
        return True
    return False


def has_current_unverified_blind_review(session: dict[str, Any]) -> bool:
    """判断当前计划与当前修订是否存在已核销但未通过的盲审记录（blocked / needs_human_review / failed）。"""
    raw = compact_blind_review(session.get("blindReview"))
    if not raw or raw.get("purpose") != "blind_review":
        return False
    if raw.get("status") not in ("blocked", "needs_human_review", "failed"):
        return False
    cur_plan_id = str(session.get("planId") or "")
    raw_plan_id = str(raw.get("planId") or "")
    if cur_plan_id:
        if raw_plan_id != cur_plan_id:
            return False
    elif raw_plan_id:
        return False
    cur_rev = int(session.get("revision") or 0)
    if raw.get("revision") != cur_rev:
        return False
    cur_target = current_review_target_digest(session)
    if raw.get("targetDigest") and cur_target and raw.get("targetDigest") != cur_target:
        return False
    return True


def effective_blind_review_enabled(session: dict[str, Any], config: dict[str, Any] | None) -> bool:
    """统一解析当前生效的 postPlanBlindReview 开关（兼顾离线工作区保留、实时配置切换与旧版会话兼容）。"""
    sc_cfg = session.get("scopeConfig") if isinstance(session.get("scopeConfig"), dict) else {}
    sc_blind_req = sc_cfg.get("postPlanBlindReview")
    sc_blind_src = str(sc_cfg.get("postPlanBlindReviewSource") or "")
    cfg_dict = config if isinstance(config, dict) else {}
    cfg_meta = cfg_dict.get("_configMeta") if isinstance(cfg_dict.get("_configMeta"), dict) else None
    if cfg_meta is not None:
        if cfg_meta.get("workspaceLoaded"):
            # 已加载实时工作区合并配置：直接以实时配置为准，不被陈旧落盘 scopeConfig 覆盖
            return bool(cfg_dict.get("postPlanBlindReview"))
        if isinstance(sc_blind_req, bool):
            if sc_blind_src == "workspace":
                # 离线只读查询或无路径 Hook 且会话明确记录了工作区覆写：沿用落盘工作区开关
                return sc_blind_req
            if sc_blind_src in ("global", "default"):
                # 工作区未覆写该项：直接反映最新全局实时开关
                return bool(cfg_dict.get("postPlanBlindReview"))
            # 历史会话仅存布尔值未记录来源：兼容旧工作区开启，同时不让旧 False 压制新开的全局 True
            return bool(sc_blind_req or cfg_dict.get("postPlanBlindReview"))
        return bool(cfg_dict.get("postPlanBlindReview"))
    if "postPlanBlindReview" in cfg_dict:
        return bool(cfg_dict.get("postPlanBlindReview"))
    return sc_blind_req if isinstance(sc_blind_req, bool) else False


def blind_review_status(session: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
    """计算当前会话完工盲审的统一脱敏投影（旧布尔值仅作历史展示，绝不推断为已核实）。"""
    cur_rev = int(session.get("revision") or 0)
    cur_plan_id = str(session.get("planId") or "")
    cur_target = current_review_target_digest(session)
    raw = compact_blind_review(session.get("blindReview"))
    legacy_bool = bool(session.get("postPlanReviewDone"))
    explicit_req = bool(session.get("explicitReviewRequired"))
    cfg_enabled = effective_blind_review_enabled(session, config)
    has_pending_cur = has_active_pending_blind_review(session)
    has_unverified_cur = has_current_unverified_blind_review(session)
    has_edits = bool(
        session.get("turnSourceEdited")
        or session.get("editedSourceFiles")
        or session.get("dirtySinceLastTest")
        or has_pending_cur
        or has_unverified_cur
    )
    required = bool(
        ((cfg_enabled and session.get("planApproved")) or explicit_req)
        and has_edits
    )

    if not raw:
        if legacy_bool:
            # 历史旧版仅存布尔值 postPlanReviewDone=True：仅作历史展示，不推断为已核实通过
            return {
                "status": "needs_human_review",
                "conclusion": "legacy_bool",
                "purpose": "unknown",
                "planId": "",
                "revision": cur_rev,
                "targetDigest": "",
                "unresolvedCount": 0,
                "unresolvedSummary": [],
                "legacy": True,
                "verified": False,
                "required": required,
                "reason": "legacy_bool_only",
            }
        return {
            "status": "pending" if required else "not_applicable",
            "conclusion": "none",
            "purpose": "unknown",
            "planId": cur_plan_id,
            "revision": cur_rev,
            "targetDigest": cur_target,
            "unresolvedCount": 0,
            "unresolvedSummary": [],
            "legacy": False,
            "verified": False,
            "required": required,
            "reason": "missing_review" if required else "",
        }

    status = raw["status"]
    reason = str(raw.get("reason") or "")
    plan_mismatch = bool(cur_plan_id and raw.get("planId") != cur_plan_id) or (
        not cur_plan_id and bool(raw.get("planId"))
    )
    rev_mismatch = raw.get("revision") != cur_rev
    target_mismatch = bool(raw.get("targetDigest") and cur_target and raw.get("targetDigest") != cur_target)

    wt_cur = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
    wt_unverified = bool(has_worktree_baseline(session) and wt_cur.get("status") != "ok")

    if status == "passed":
        if raw.get("purpose") != "blind_review" or raw.get("conclusion") != "passed":
            status = "needs_human_review"
            reason = reason or "invalid_purpose_or_conclusion"
        elif int(raw.get("unresolvedCount") or 0) > 0:
            status = "blocked"
            reason = reason or "unresolved_issues"
        elif not raw.get("planId") or not raw.get("targetDigest"):
            status = "needs_human_review"
            reason = reason or "missing_binding"
        elif plan_mismatch or rev_mismatch or target_mismatch:
            status = "stale"
            reason = "plan_changed" if plan_mismatch else "revision_or_target_changed"
        elif wt_unverified:
            status = "needs_human_review"
            reason = reason or "unverified_worktree"
    elif status in ("blocked", "needs_human_review", "failed") and (plan_mismatch or rev_mismatch or target_mismatch):
        status = "stale"
        reason = "plan_changed" if plan_mismatch else "revision_or_target_changed"

    # 若当前计划与修订的记录在校验时降级为未通过（如工作树未核实或未决数>0），跨轮同样保持 required 一致
    if (
        not required
        and raw.get("purpose") == "blind_review"
        and status in ("blocked", "needs_human_review", "failed")
        and not (plan_mismatch or rev_mismatch or target_mismatch)
        and ((cfg_enabled and session.get("planApproved")) or explicit_req)
    ):
        required = True

    # 若 dispatchLedger 存在对应派发条目且已被标记为 unknown / conflict / cancelled / reconciled_with_issue，
    # 即使历史 blindReview 仍保留 status=passed，当前 verified 必须为 False，确保与 receiptSummary 四端一致。
    ledger = session.get("dispatchLedger") if isinstance(session.get("dispatchLedger"), dict) else {}
    led_entry: dict[str, Any] | None = None
    for lk in (str(raw.get("callKey") or ""), str(raw.get("subagentId") or "")):
        if lk and isinstance(ledger.get(lk), dict):
            led_entry = ledger[lk]
            break
    ledger_impaired = bool(
        isinstance(led_entry, dict)
        and (
            led_entry.get("conflict") is True
            or led_entry.get("cancelled") is True
            or str(led_entry.get("receiptState") or "") in ("unknown", "reconciled_with_issue")
        )
    )
    verified = bool(
        status == "passed"
        and raw.get("purpose") == "blind_review"
        and raw.get("conclusion") == "passed"
        and int(raw.get("unresolvedCount") or 0) == 0
        and not raw.get("legacy")
        and not ledger_impaired
    )
    out = dict(raw)
    out["status"] = status
    out["verified"] = verified
    out["required"] = required
    out["legacy"] = bool(raw.get("legacy"))
    if reason:
        out["reason"] = reason
    return out


def _format_dev_source(dev_source: str, dev_mode: str) -> str:
    if dev_mode == "none" or dev_source == "default":
        return "local_observed"
    if dev_source == "workspace":
        return f"workspace (.agents/agy-pilot.json · {dev_mode})"
    if dev_source == "global":
        return f"global (config.json · {dev_mode})"
    return f"{dev_source} ({dev_mode})"


def _format_delivery_source(dlv_source: str, dev_mode: str) -> str:
    if dlv_source == "pilot-checks.json":
        return "workspace (.agents/pilot-checks.json)"
    if dlv_source == "workspace":
        return f"workspace (.agents/agy-pilot.json · {dev_mode})"
    if dlv_source == "global":
        return f"global (config.json · {dev_mode})"
    return "local_observed"


def _format_release_source(rel_source: str) -> str:
    if rel_source == "ci.yml+package.py":
        return ".github/workflows/ci.yml + scripts/package.py"
    if rel_source == "ci.yml":
        return ".github/workflows/ci.yml"
    if rel_source == "package.py":
        return "scripts/package.py"
    return "release_inputs"


def _row_status_for_check_entry(session: dict[str, Any], entry: dict[str, Any]) -> str:
    rev = int(session.get("revision") or 0)
    status = entry["status"] if entry.get("revision") == rev else "stale"
    if entry.get("status") == "passed" and entry.get("exitCode") is None and status == "passed":
        status = "unknown"
    ts = str(entry.get("treeStatus") or "")
    if entry.get("status") == "passed" and status == "passed" and ts and ts != "ok":
        status = "unknown"
    return status


def _latest_checked_at(items: list[dict[str, Any]]) -> int | None:
    times = [
        it["checkedAt"]
        for it in items
        if type(it.get("checkedAt")) is int and it["checkedAt"] >= 0
    ]
    return max(times) if times else None


def _derive_layer_status(items: list[dict[str, Any]], *, has_required: bool) -> str:
    if not items:
        return "untested"
    statuses = [it["status"] for it in items]
    if "failed" in statuses:
        return "failed"
    if "unknown" in statuses:
        return "unknown"
    if "stale" in statuses:
        return "stale"
    if "untested" in statuses:
        return "untested"
    if all(st == "passed" for st in statuses):
        return "passed"
    return "untested" if has_required else "unknown"


def _freshness_for_status(status: str, checked_at: int | None) -> str:
    if status == "stale":
        return "stale"
    if status == "untested":
        return "missing"
    if status == "unknown":
        return "unverified"
    if checked_at is not None or status in ("passed", "failed"):
        return "fresh"
    return "missing"


def _row_to_dev_item(row: dict[str, Any]) -> dict[str, Any]:
    """将单条快照检查行转换为开发层范围展示条目。"""
    return {
        "name": row["name"],
        "status": row["status"],
        "revision": row.get("revision"),
        "exitCode": row.get("exitCode"),
        "checkedAt": row.get("checkedAt"),
        "source": row.get("source", ""),
        "reason": row.get("reason", ""),
    }


def _build_development_scope(
    rev: int,
    rows: list[dict[str, Any]],
    req_map: dict[str, Any],
    dev_mode: str,
    dev_source: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """构建开发层（development）范围摘要，并返回条目与缺口供无交付声明时回退。"""
    dev_rows = [r for r in rows if r.get("required")] if req_map else list(rows)
    dev_items: list[dict[str, Any]] = []
    dev_gaps: list[str] = []
    for r in dev_rows:
        dev_items.append(_row_to_dev_item(r))
        if r["status"] != "passed":
            reason_txt = r.get("reason") or {
                "untested": "未执行",
                "failed": "执行失败",
                "stale": "源码已变更，需复验",
                "unknown": "结果未核实",
            }.get(r["status"], r["status"])
            dev_gaps.append(f"{r['name']}：{reason_txt}")
    # 同时保留开发层非必需但已失败/阻塞的检查，防止隐藏当前失败
    for r in rows:
        if r not in dev_rows and (r["status"] == "failed" or r.get("blocking")):
            dev_items.append(_row_to_dev_item(r))
            dev_gaps.append(f"{r['name']}：{r.get('reason') or r['status']}")

    dev_total = len(dev_items)
    dev_passed = sum(1 for it in dev_items if it["status"] == "passed")
    dev_failed = sum(1 for it in dev_items if it["status"] == "failed")
    dev_untested = sum(1 for it in dev_items if it["status"] in ("untested", "stale", "unknown"))
    dev_status = _derive_layer_status(dev_items, has_required=bool(req_map))
    dev_checked_at = _latest_checked_at(dev_items)
    if dev_total == 0:
        dev_summary = "开发检查 0/0（尚无记录）"
    elif dev_total == 1 and dev_passed == 1:
        dev_summary = f"本地单测 1/1（{dev_items[0]['name']}）"
    else:
        dev_summary = f"开发检查 {dev_passed}/{dev_total}"
    development = {
        "id": "development",
        "label": "开发",
        "status": dev_status,
        "configSource": _format_dev_source(dev_source, dev_mode),
        "revision": rev,
        "checkedAt": dev_checked_at,
        "freshness": _freshness_for_status(dev_status, dev_checked_at),
        "passedCount": dev_passed,
        "totalCount": dev_total,
        "failedCount": dev_failed,
        "untestedCount": dev_untested,
        "unauthorizedCount": 0,
        "summaryText": dev_summary,
        "gaps": dev_gaps,
        "items": dev_items,
    }
    return development, dev_items, dev_gaps


def _make_delivery_item(
    session: dict[str, Any],
    *,
    name: str,
    cmd_label: str,
    entry: dict[str, Any] | None,
    authorized: bool,
    missing_reason: str,
) -> tuple[dict[str, Any], str, str]:
    """统一构造单条交付层检查展示项，返回 (item, status, gap_or_empty)。"""
    if entry is not None:
        st = _row_status_for_check_entry(session, entry)
        c_at = entry.get("checkedAt") if type(entry.get("checkedAt")) is int else entry.get("treeCheckedAt")
        reason = str(entry.get("reason") or "")
        item = {
            "name": name,
            "cmdLabel": cmd_label,
            "status": st,
            "revision": entry.get("revision"),
            "exitCode": entry.get("exitCode"),
            "checkedAt": c_at if type(c_at) is int else None,
            "authorized": authorized,
            "reason": reason,
        }
        return item, st, f"{name}：{reason or st}" if st != "passed" else ""
    item = {
        "name": name,
        "cmdLabel": cmd_label,
        "status": "untested",
        "revision": None,
        "exitCode": None,
        "checkedAt": None,
        "authorized": authorized,
        "reason": missing_reason,
    }
    return item, "untested", f"{name}：{missing_reason}"


def _build_delivery_scope(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    *,
    rev: int,
    req_map: dict[str, Any],
    checks_map: dict[str, Any],
    sc_cfg: dict[str, Any],
    dev_mode: str,
    dlv_source: str,
    dev_items: list[dict[str, Any]],
    dev_gaps: list[str],
) -> dict[str, Any]:
    """构建交付层（delivery）范围摘要，合并工作区交付清单、必需项与盲审门禁。"""
    _dlv_severity = {"failed": 4, "unknown": 3, "stale": 2, "untested": 1, "passed": 0}
    dlv_decl = sc_cfg.get("deliveryChecks") if isinstance(sc_cfg.get("deliveryChecks"), dict) else {}
    req_sem_map = sc_cfg.get("requiredSemKeys") if isinstance(sc_cfg.get("requiredSemKeys"), dict) else {}
    sem_to_entries: dict[str, list[dict[str, Any]]] = {}
    for ck, entry in checks_map.items():
        if (
            isinstance(entry, dict)
            and "@" not in str(ck)
            and "@" not in str(entry.get("name") or "")
        ):
            sk = str(entry.get("semKey") or req_sem_map.get(ck) or "")
            if sk:
                sem_to_entries.setdefault(sk, []).append(entry)
    dlv_items: list[dict[str, Any]] = []
    dlv_gaps: list[str] = []
    seen_keys: set[str] = set()
    seen_sems: set[str] = set()
    seen_sem_statuses: dict[str, str] = {}

    def _match_check_entry(ck: str, sk: str) -> dict[str, Any] | None:
        candidates: list[dict[str, Any]] = []
        exact = checks_map.get(ck)
        if isinstance(exact, dict):
            candidates.append(exact)
        if sk and sk in sem_to_entries:
            for item_e in sem_to_entries[sk]:
                if item_e not in candidates:
                    candidates.append(item_e)
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda e: (
                _dlv_severity.get(_row_status_for_check_entry(session, e), 0),
                e.get("checkedAt") if type(e.get("checkedAt")) is int else -1,
            ),
        )

    for ck, spec in dlv_decl.items():
        if not isinstance(spec, dict):
            continue
        tag = str(spec.get("tag") or spec.get("label") or ck)[:48]
        sk = str(spec.get("semKey") or "")
        authorized = spec.get("authorized", True) is not False
        matched = _match_check_entry(ck, sk)
        seen_keys.add(ck)
        if sk:
            seen_sems.add(sk)
        if matched:
            cmd_label = matched.get("name") or spec.get("label") or tag
            item, st, gap = _make_delivery_item(
                session, name=tag, cmd_label=cmd_label, entry=matched, authorized=authorized, missing_reason=""
            )
            if sk and _dlv_severity.get(st, 0) >= _dlv_severity.get(seen_sem_statuses.get(sk, ""), -1):
                seen_sem_statuses[sk] = st
            dlv_items.append(item)
            if gap:
                dlv_gaps.append(gap)
        else:
            if sk and sk not in seen_sem_statuses:
                seen_sem_statuses[sk] = "untested"
            reason = "未获授权" if not authorized else "未执行"
            item, _, gap = _make_delivery_item(
                session,
                name=tag,
                cmd_label=spec.get("label") or tag,
                entry=None,
                authorized=authorized,
                missing_reason=reason,
            )
            dlv_items.append(item)
            dlv_gaps.append(gap)

    # 不得跳过已有 requiredChecks 必需项（仅对语义指纹已覆盖且无未暴露失败的等价项去重）
    for rk, rlabel in req_map.items():
        if rk in seen_keys:
            continue
        entry = checks_map.get(rk) if isinstance(checks_map.get(rk), dict) else None
        req_sem = str(req_sem_map.get(rk) or (entry.get("semKey") if entry else "") or "")
        if req_sem and req_sem in seen_sems:
            entry_st = _row_status_for_check_entry(session, entry) if entry else "untested"
            if entry_st != "failed" or seen_sem_statuses.get(req_sem) == "failed":
                continue
        item, _, gap = _make_delivery_item(
            session, name=rlabel, cmd_label=rlabel, entry=entry, authorized=True, missing_reason="未执行"
        )
        dlv_items.append(item)
        if gap:
            dlv_gaps.append(gap)

    if not dlv_items and dev_items:
        dlv_items = [dict(it, authorized=True) for it in dev_items]
        dlv_gaps = list(dev_gaps)

    # 盲审要求并入交付层状态，避免未解决的盲审阻塞在交付层显示通过
    br = blind_review_status(session, config)
    dlv_total = len(dlv_items)
    dlv_passed = sum(1 for it in dlv_items if it["status"] == "passed")
    dlv_failed = sum(1 for it in dlv_items if it["status"] == "failed")
    dlv_unauthorized = sum(1 for it in dlv_items if it["status"] == "untested" and not it.get("authorized", True))
    dlv_untested = sum(1 for it in dlv_items if it["status"] in ("untested", "stale", "unknown") and it.get("authorized", True))
    dlv_status = _derive_layer_status(dlv_items, has_required=bool(dlv_decl or req_map))
    if br.get("required") and not br.get("verified"):
        br_st = str(br.get("status") or "pending")
        if br_st in ("blocked", "failed"):
            dlv_status = "failed"
            dlv_gaps.append(f"完工盲审：{br_st}（未决 {int(br.get('unresolvedCount') or 0)}）")
        elif dlv_status == "passed":
            dlv_status = "stale" if br_st == "stale" else "unknown"
            dlv_gaps.append(f"完工盲审：{br_st}")
    elif br.get("status") == "blocked":
        dlv_status = "failed"
        dlv_gaps.append(f"完工盲审：未决阻塞 {int(br.get('unresolvedCount') or 0)} 项")

    dlv_checked_at = _latest_checked_at(dlv_items)
    if dlv_total == 0:
        dlv_summary = "交付检查 0/0（未声明必需项）"
    else:
        parts = [f"交付检查 {dlv_passed}/{dlv_total}"]
        if dlv_failed:
            parts.append(f"失败 {dlv_failed}")
        if dlv_unauthorized:
            parts.append(f"未获授权 {dlv_unauthorized}")
        if dlv_untested:
            parts.append(f"待执行/复验 {dlv_untested}")
        dlv_summary = " · ".join(parts)
    return {
        "id": "delivery",
        "label": "交付",
        "status": dlv_status,
        "configSource": _format_delivery_source(dlv_source, dev_mode),
        "revision": rev,
        "checkedAt": dlv_checked_at,
        "freshness": _freshness_for_status(dlv_status, dlv_checked_at),
        "passedCount": dlv_passed,
        "totalCount": dlv_total,
        "failedCount": dlv_failed,
        "untestedCount": dlv_untested,
        "unauthorizedCount": dlv_unauthorized,
        "summaryText": dlv_summary,
        "gaps": dlv_gaps,
        "items": dlv_items,
    }


def _build_release_scope(session: dict[str, Any], rev: int, rel_source: str) -> dict[str, Any]:
    """构建发布层（release）范围摘要，严格绑定当前 revision 与独立 releaseTarget。"""
    rel_inputs = [str(x) for x in (session.get("releaseInputsChanged") or []) if isinstance(x, str) and x]
    rel_ev = session.get("releaseEvidence") if isinstance(session.get("releaseEvidence"), dict) else {}
    rel_target = session.get("releaseTarget") if isinstance(session.get("releaseTarget"), dict) else {}
    rel_gaps: list[str] = []
    rel_items: list[dict[str, Any]] = []
    raw_checked_at = rel_ev.get("checkedAt")
    rel_checked_at = raw_checked_at if type(raw_checked_at) is int and raw_checked_at >= 0 else None
    ev_status = str(rel_ev.get("status") or "")
    raw_ev_rev = rel_ev.get("revision")
    ev_rev = raw_ev_rev if type(raw_ev_rev) is int and raw_ev_rev >= 0 else None
    ev_commit, ev_artifact, ev_invalid = _parse_release_binding(rel_ev)

    raw_tgt_rev = rel_target.get("revision")
    tgt_rev = raw_tgt_rev if (type(raw_tgt_rev) is int and raw_tgt_rev >= 0) else None
    tgt_commit, tgt_artifact, tgt_invalid = _parse_release_binding(rel_target)

    if not ev_status or ev_status not in ("passed", "failed", "unknown"):
        rel_status = "untested"
        rel_gaps.append("缺少绑定当前提交或产物的远端 CI / 打包发布证据")
        if rel_inputs:
            rel_gaps.append(f"发布输入已变动：{', '.join(rel_inputs[:5])}（待核对发布包与 CI）")
    else:
        input_stale = bool(rel_inputs or rel_ev.get("staleByInputs"))
        if ev_status == "failed":
            rel_status = "failed"
            rel_gaps.append("远端 CI / 发布检查失败")
        elif ev_status == "unknown":
            rel_status = "unknown"
            rel_gaps.append("远端 CI / 发布检查结果未核实")
        elif ev_rev is None:
            rel_status = "unknown"
            rel_gaps.append("发布证据缺少有效的源码版本 revision 绑定，保守待核对")
        elif ev_invalid or not (ev_commit or ev_artifact):
            rel_status = "unknown"
            rel_gaps.append("发布证据缺少合法完整提交哈希（40/64 位 hex）或完整 SHA-256 产物摘要")
        elif input_stale or ev_rev != rev:
            rel_status = "stale"
            if rel_inputs:
                rel_gaps.append(f"发布输入已变动：{', '.join(rel_inputs[:5])}，相关发布证据待核对")
            if ev_rev != rev:
                rel_gaps.append(f"源码版本已推进至 r{rev}（发布证据对应 r{ev_rev}）")
        elif tgt_invalid or not (tgt_commit or tgt_artifact):
            rel_status = "unknown"
            rel_gaps.append("缺少有效的独立当前发布目标（releaseTarget），无法核验发布证据，保守待核对")
        elif tgt_rev is None:
            rel_status = "unknown"
            rel_gaps.append("独立当前发布目标（releaseTarget）缺少有效的源码版本 revision 绑定，保守待核对")
        elif tgt_rev != rev:
            rel_status = "stale"
            rel_gaps.append(f"独立当前发布目标对应 r{tgt_rev}，落后于当前源码版本 r{rev}")
        elif ev_commit != tgt_commit or ev_artifact != tgt_artifact:
            rel_status = "unknown"
            if tgt_commit and not ev_commit:
                rel_gaps.append("发布证据缺少独立当前发布目标要求的完整提交哈希，保守待核对")
            elif ev_commit != tgt_commit:
                rel_gaps.append("发布证据提交哈希与独立当前发布目标不符，保守待核对")
            if tgt_artifact and not ev_artifact:
                rel_gaps.append("发布证据缺少独立当前发布目标要求的完整 SHA-256 产物摘要，保守待核对")
            elif ev_artifact != tgt_artifact:
                rel_gaps.append("发布证据产物摘要与独立当前发布目标不符，保守待核对")
        else:
            rel_status = "passed"
        rel_items.append(
            {
                "name": str(rel_ev.get("source") or "release_ci"),
                "status": rel_status,
                "revision": ev_rev,
                "commit": ev_commit,
                "artifactDigest": ev_artifact,
                "checkedAt": rel_checked_at,
            }
        )

    rel_passed = 1 if rel_status == "passed" else 0
    rel_total = max(1, len(rel_items))
    rel_summary = {
        "passed": f"发布证据已绑定（{ev_commit[:12] if ev_commit else ev_artifact[:19]}）",
        "failed": "发布检查失败",
        "stale": f"发布证据待核对（输入/版本变动：{', '.join(rel_inputs[:3]) or f'r{rev}'}）",
        "unknown": "发布证据未核实（待核对）",
        "untested": "发布未验证（仅本地检查，缺远端 CI/产物证据）",
    }[rel_status]
    return {
        "id": "release",
        "label": "发布",
        "status": rel_status,
        "configSource": _format_release_source(rel_source),
        "revision": rev,
        "checkedAt": rel_checked_at,
        "freshness": _freshness_for_status(rel_status, rel_checked_at),
        "passedCount": rel_passed,
        "totalCount": rel_total,
        "failedCount": 1 if rel_status == "failed" else 0,
        "untestedCount": 0 if rel_status in ("passed", "failed") else 1,
        "unauthorizedCount": 0,
        "changedInputs": rel_inputs,
        "summaryText": rel_summary,
        "gaps": rel_gaps,
        "items": rel_items,
    }


def scope_summary(session: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
    """统一生成开发/交付/发布三层验收范围摘要（CLI、交接卡与面板共用）。"""
    rev = int(session.get("revision") or 0)
    rows = snapshot(session)
    req_map = session.get("requiredChecks") or {}
    checks_map = session.get("checks") or {}
    sc_cfg = session.get("scopeConfig") if isinstance(session.get("scopeConfig"), dict) else {}
    dev_mode = str(sc_cfg.get("devMode") or ("requiredChecks" if req_map else "none"))
    dev_source = str(sc_cfg.get("devSource") or ("default" if not req_map else "global"))
    dlv_source = str(sc_cfg.get("deliverySource") or ("default" if not req_map else dev_source))
    rel_source = str(sc_cfg.get("releaseSource") or "default")

    development, dev_items, dev_gaps = _build_development_scope(rev, rows, req_map, dev_mode, dev_source)
    delivery = _build_delivery_scope(
        session,
        config,
        rev=rev,
        req_map=req_map,
        checks_map=checks_map,
        sc_cfg=sc_cfg,
        dev_mode=dev_mode,
        dlv_source=dlv_source,
        dev_items=dev_items,
        dev_gaps=dev_gaps,
    )
    release = _build_release_scope(session, rev, rel_source)
    return {
        "development": development,
        "delivery": delivery,
        "release": release,
    }


def record_revision_step(
    session: dict[str, Any],
    revision: int,
    step: int,
    *,
    explicit_edit_step: int | None = None,
) -> None:
    """记录指定源码版本开始时的日志步号水位，并按版本号保留最近记录（显式编辑步号单独记录）。"""
    session["revisionStep"] = step
    session["revisionStepRev"] = revision
    for field, val in (("revisionSteps", step), ("revisionEditSteps", explicit_edit_step)):
        if type(val) is not int:
            continue
        rev_map = session.get(field)
        if not isinstance(rev_map, dict):
            rev_map = session[field] = {}
        rev_map[str(revision)] = val
        if len(rev_map) > MAX_REVISION_STEPS:
            ordered = sorted(
                ((k, v) for k, v in rev_map.items() if isinstance(k, str) and k.isdigit() and type(v) is int),
                key=lambda kv: int(kv[0]),
            )[-MAX_REVISION_STEPS:]
            session[field] = dict(ordered)


def launch_floor(session: dict[str, Any], revision: int) -> int | None:
    """返回指定版本可接受的最早规划步号水位（不含），无法确定时返回 None。"""
    if revision == 0:
        return -1
    rev_steps = session.get("revisionSteps")
    if isinstance(rev_steps, dict):
        val = rev_steps.get(str(revision))
        if type(val) is int:
            return val
    step = session.get("revisionStep")
    if session.get("revisionStepRev") == revision and type(step) is int:
        return step
    return None


def revision_for_step(session: dict[str, Any], step: int | None) -> int:
    """结合各源码版本修改时的步号水位与编辑自身步号，推断未预先登记且无调用 ID 的调用所属源码版本。

    若编辑自身显式携带 stepIdx，则 step <= edit_step（含同规划步无法证明先后）保守归到更早版本；
    仅有日志估算水位 floor 时，step < floor 归到更早版本，step >= floor 归属当前版本。
    """
    cur_rev = int(session.get("revision") or 0)
    if type(step) is not int or cur_rev <= 0:
        return cur_rev
    known: dict[int, int] = {}
    rev_steps = session.get("revisionSteps")
    if isinstance(rev_steps, dict):
        for k, v in rev_steps.items():
            if isinstance(k, str) and k.isdigit() and type(v) is int:
                known[int(k)] = v
    rs, rsr = session.get("revisionStep"), session.get("revisionStepRev")
    if type(rs) is int and type(rsr) is int and rs >= 0 and rsr not in known:
        known[rsr] = rs
    explicit: dict[int, int] = {}
    rev_edit_steps = session.get("revisionEditSteps")
    if isinstance(rev_edit_steps, dict):
        for k, v in rev_edit_steps.items():
            if isinstance(k, str) and k.isdigit() and type(v) is int:
                explicit[int(k)] = v
    if not known and not explicit:
        return cur_rev
    rev = cur_rev
    while rev > 0:
        edit_step = explicit.get(rev)
        if edit_step is not None:
            if step > edit_step:
                return rev
            rev -= 1
            continue
        floor = known.get(rev)
        if floor is None:
            break
        if step >= floor:
            return rev
        rev -= 1
    return rev


def planner_ceiling(session: dict[str, Any], revision: int, floor: int | None) -> int | None:
    """返回指定版本在无步号指纹回填时的规划步号上界（含）：取后续最近一次有效推进的版本水位。"""
    rev_steps = session.get("revisionSteps")
    if not isinstance(rev_steps, dict):
        return None
    next_steps = sorted(
        (int(k), v) for k, v in rev_steps.items()
        if isinstance(k, str) and k.isdigit() and int(k) > revision and type(v) is int
    )
    for _, step in next_steps:
        # 仅当新版本开始时水位严格推进才作为上界，避免日志停滞时把旧版本挡在外面反被新版本抢领
        if floor is None or step > floor:
            return step
    return None


def clear_pending_meta(entry: dict[str, Any]) -> None:
    """移除单条检查记录上的旧版延迟对账元数据。"""
    for meta_key in PENDING_META_KEYS:
        entry.pop(meta_key, None)


def has_pending_checks(session: dict[str, Any]) -> bool:
    """快速判断会话中是否存在待从 transcript.jsonl 延迟回填的调用。"""
    return bool(session.get("pendingReconciles"))


def _queue(session: dict[str, Any]) -> list[dict[str, Any]]:
    queue = session.get("pendingReconciles")
    if not isinstance(queue, list):
        queue = session["pendingReconciles"] = []
    return queue


def next_seq(session: dict[str, Any]) -> int:
    """分配会话内单调递增的调用执行序号。"""
    seq = int(session.get("checkSeq") or 0) + 1
    session["checkSeq"] = seq
    return seq


def seq_key(seq: int, sub: int = 0) -> tuple[int, int]:
    """生成规范化的双级顺序键 (seq, sub)，支持同规划步派生兄弟保持严格全序。"""
    return (int(seq), int(sub) if type(sub) is int and sub > 0 else 0)


def rec_seq_key(rec: dict[str, Any]) -> tuple[int, int]:
    """从状态记录中提取双级顺序键 (seq, sub)，缺省 sub 视为 0。"""
    raw_seq = rec.get("seq")
    raw_sub = rec.get("sub")
    return (
        raw_seq if type(raw_seq) is int else 0,
        raw_sub if type(raw_sub) is int and raw_sub > 0 else 0,
    )


def _set_sub(target: dict[str, Any], sub: int) -> None:
    """仅当 sub > 0 时写入子序号字段，保持常规单调用状态结构完全兼容。"""
    if type(sub) is int and sub > 0:
        target["sub"] = sub
    else:
        target.pop("sub", None)


def drop_pending_call(session: dict[str, Any], call_id: str, event_key: str = "") -> None:
    """同一调用后续收到即时最终结果或被取消时，移除其待对账记录，避免重复计次。"""
    if not call_id and not event_key:
        return
    queue = _queue(session)
    queue[:] = [
        item for item in queue
        if not ((call_id and item.get("callId") == call_id)
                or (event_key and item.get("eventKey") == event_key))
    ]


def enqueue_pending(session: dict[str, Any], item: dict[str, Any]) -> None:
    """按调用独立入队；超出上限时淘汰最早的记录，认领其步号并对未覆盖检查项保守置 hardBlock unknown。"""
    queue = _queue(session)
    queue.append(item)
    queue.sort(key=rec_seq_key)
    while len(queue) > MAX_PENDING_RECONCILES:
        evicted = queue.pop(0)
        remember_claim(session, evicted.get("step"))
        session["pendingQueueOverflows"] = int(session.get("pendingQueueOverflows") or 0) + 1
        ev_rev, ev_seq = evicted["revision"], evicted["seq"]
        ev_sub = int(evicted.get("sub") or 0)
        ev_key = evicted["key"]
        ev_label = evicted.get("label") or ""
        if type(ev_rev) is not int or ev_rev < 0:
            continue
        checks = session["checks"]
        # 无论当前版本还是旧版本延迟入队调用被队列提前淘汰并失去对账机会，只要未被更新证据覆盖均须保守保留 hardBlock 与水位
        for k in item_keys(evicted):
            if _superseded(session, k, ev_rev, ev_seq, sub=ev_sub):
                continue
            entry = checks.get(k)
            if isinstance(entry, dict):
                if (
                    entry.get("status") in ("passed", "unknown")
                    and (entry.get("revision", -1) < ev_rev
                         or (entry.get("revision") == ev_rev and rec_seq_key(entry) <= (ev_seq, ev_sub)))
                ):
                    entry.update(revision=ev_rev, exitCode=None, status="unknown", seq=ev_seq, hardBlock=True)
                    _set_sub(entry, ev_sub)
                    _floor_merge(session, k, {
                        "rev": ev_rev, "seq": ev_seq, "sub": ev_sub,
                        "kind": "unknown", "code": None, "label": entry.get("name") or ev_label,
                    })
            elif k == ev_key and _reserve_slot(session, k):
                row: dict[str, Any] = {
                    "name": ev_label,
                    "revision": ev_rev,
                    "exitCode": None,
                    "status": "unknown",
                    "seq": ev_seq,
                    "hardBlock": True,
                }
                _set_sub(row, ev_sub)
                checks[k] = row
                _floor_merge(session, k, {
                    "rev": ev_rev, "seq": ev_seq, "sub": ev_sub,
                    "kind": "unknown", "code": None, "label": ev_label,
                })


def remember_claim(session: dict[str, Any], step: Any) -> None:
    """记录已被某次调用认领的结果行步号。"""
    if type(step) is not int:
        return
    steps = session.get("claimedSteps")
    if not isinstance(steps, list):
        steps = session["claimedSteps"] = []
    if step not in steps:
        steps.append(step)
        del steps[:-MAX_CLAIMED_STEPS]


def claimed_steps(session: dict[str, Any]) -> set[int]:
    """已认领步号：历史已结算调用的步号 + 仍在队列中绑定了步号的调用。"""
    steps = {s for s in (session.get("claimedSteps") or []) if type(s) is int}
    steps.update(it["step"] for it in _queue(session) if type(it.get("step")) is int)
    return steps


def item_keys(item: dict[str, Any]) -> list[str]:
    """队列记录覆盖的全部检查项：占位键以及组合检查的各成员。"""
    keys = [item["key"]]
    for member in item.get("members") or []:
        keys.append(member[0])
    return keys


def newer_pending_covers(
    session: dict[str, Any],
    key: str,
    seq: int,
    *,
    revision: int | None = None,
    sub: int = 0,
) -> bool:
    """是否存在直接指向该检查项且版本/顺序更晚的未结算调用。

    仅比较 item["key"]（不拿组合检查的 members 去阻塞较早单项写入自身键）：
    组合检查若后续通过会按更大 (rev, seq, sub) 覆盖成员，若后续失败则只更新组合占位键，
    不应让更早的单项结果永久卡在 unknown；更早源码版本的待对账项绝不阻塞新版本有效通过。
    """
    cur_seq = seq_key(seq, sub)
    for item in _queue(session):
        if item["key"] != key:
            continue
        it_seq = rec_seq_key(item)
        if revision is None:
            if it_seq > cur_seq:
                return True
        else:
            it_rev = int(item.get("revision") or 0)
            if it_rev > revision or (it_rev == revision and it_seq > cur_seq):
                return True
    return False


def _sync_verdict(session: dict[str, Any]) -> bool | None:
    """根据当前检查快照重算最终验收结论与脏标记。"""
    result = verdict(session)
    session["lastTestPassed"] = session["sessionLastTestPassed"] = result
    if result is True:
        session["dirtySinceLastTest"] = session["sessionDirtySinceLastTest"] = False
        session["sessionExternalOnlyDirty"] = False
        session["compactCarryoverDirty"] = False
        session["lastUnknownGapKey"] = ""
    elif session["revision"] or session["editedSourceFiles"] or session["sessionEditedFiles"]:
        session["sessionDirtySinceLastTest"] = True
        if session.get("turnSourceEdited") or session["editedSourceFiles"]:
            session["dirtySinceLastTest"] = True
            session["sessionExternalOnlyDirty"] = False
    return result


def _reserve_slot(session: dict[str, Any], key: str) -> bool:
    """检查项达到上限时淘汰一条非必需的通过记录；无可淘汰项时标记溢出并返回 False。"""
    checks = session["checks"]
    if key in checks or len(checks) < MAX_CHECKS:
        return True
    discard = next((k for k, row in checks.items() if row["status"] == "passed"
                    and k not in session["requiredChecks"]), None)
    if not discard:
        session["checksOverflow"] = True
        return False
    del checks[discard]
    return True


def record(
    session: dict,
    command: str,
    status: str,
    code: int | None,
    revision: int,
    config: dict,
    commands: list[str],
    *,
    step: int | None = None,
    start_step: int | None = None,
    call_id: str = "",
    cmd_hash: str = "",
    min_step: int | None = None,
    reliable: bool = True,
    seq: int | None = None,
    sub: int = 0,
    event_key: str = "",
    scope_commands: list[str] | None = None,
    check_key: str = "",
    check_label: str = "",
    member_pairs: list[list[str]] | None = None,
    anon: bool = False,
    dir_fp: str = "",
    unverified_launch: bool = False,
    source: str = "",
    start_tree: dict[str, Any] | None = None,
    tree: dict[str, Any] | None = None,
    reason: str = "",
    plan_id: str = "",
    plan_bound: bool = False,
    build_identity: dict[str, Any] | None = None,
    tx_pos: dict[str, Any] | None = None,
) -> None:
    sync_requirements(session, config)
    checks = session["checks"]
    # 同一调用的最终结果到达时，移除其此前的待对账记录（结果以本次为准，避免重复计次）
    drop_pending_call(session, str(call_id or ""), str(event_key or ""))
    # 沿用该调用首次分配的序号；若调用方未预分配（如直接调用单测）则即时分配新序号
    if type(seq) is int and seq > 0:
        if seq > int(session.get("checkSeq") or 0):
            session["checkSeq"] = seq
    else:
        seq = next_seq(session)
        sub = 0
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    if not commands:
        commands = [command]
    original_commands = list(commands)
    scope = list(scope_commands) if scope_commands else list(commands)
    # 完整执行范围含多个子命令时按组合记录（保留 cd 等前置/后置范围），成员仅用于通过时分配证据
    group = len(scope) > 1
    open_command = " && ".join(scope) if group else commands[0]
    root_identity = identity(open_command)
    resolved_key = check_key or root_identity
    # 仅项目根作用域的检查生成无目录语义指纹与脱敏作用域，防止子目录命令借 semKey/checkScope 冒充项目根交付项
    resolved_sem_key = semantic_identity(open_command) if resolved_key == root_identity else ""
    resolved_scope = infer_check_scope(open_command) if (resolved_key == root_identity and not group) else {}
    resolved_label = command_label(check_label) if check_label else command_label(open_command)
    if member_pairs is not None:
        members_pairs = [[m[0], command_label(m[1])] for m in member_pairs] if group else []
    else:
        members_pairs = [[identity(part), command_label(part)] for part in original_commands] if group else []
    member_scopes: dict[str, dict[str, Any]] = {}
    if group and not dir_fp:
        for part in original_commands:
            p_scope = infer_check_scope(part)
            if p_scope:
                member_scopes[identity(part)] = p_scope

    # 仅对可靠命令的 unknown 状态按调用独立入队，供后续日志落盘后逐条回填
    item: dict[str, Any] | None = None
    if status == "unknown" and reliable and (
        type(step) is int or bool(call_id) or bool(cmd_hash)
    ):
        item = {"seq": seq, "revision": revision, "key": resolved_key,
                "label": resolved_label}
        _set_sub(item, eff_sub)
        if type(step) is int:
            item["step"] = step
        eff_start = start_step if type(start_step) is int else (step if type(step) is int else None)
        if eff_start is not None:
            item["startStep"] = eff_start
        if call_id:
            item["callId"] = str(call_id)[:128]
        if event_key:
            item["eventKey"] = str(event_key)[:64]
        if cmd_hash:
            item["cmdHash"] = str(cmd_hash)[:64]
        if dir_fp:
            item["dirFp"] = str(dir_fp)[:64]
        if resolved_sem_key:
            item["semKey"] = resolved_sem_key[:32]
        if resolved_scope:
            item["checkScope"] = resolved_scope
        if member_scopes:
            item["memberScopes"] = member_scopes
        if unverified_launch:
            item["unverifiedLaunch"] = True
        clean_start_tree = compact_snapshot(start_tree)
        if clean_start_tree:
            item["startTree"] = clean_start_tree
        if plan_bound or plan_id:
            item["planId"] = str(plan_id)[:32]
            item["planBound"] = True
        if isinstance(build_identity, dict) and build_identity:
            from core.execution_receipt import sanitize_build_identity  # noqa: PLC0415

            clean_bi = sanitize_build_identity(build_identity)
            if clean_bi:
                item["buildIdentity"] = clean_bi
        if isinstance(tx_pos, dict) and tx_pos:
            clean_pos = {
                k: int(tx_pos[k])
                for k in ("fileDev", "fileIno", "fileSize", "offset")
                if type(tx_pos.get(k)) is int and tx_pos[k] >= 0
            }
            if clean_pos:
                item["txPos"] = clean_pos
        if type(min_step) is int:
            item["minStep"] = min_step
            floor = launch_floor(session, revision)
            if floor is not None:
                item["launchFloor"] = floor
        if group:
            item["members"] = members_pairs

    # A job started before a write cannot certify the new revision or erase newer evidence.
    if revision != session["revision"]:
        # 旧版本调用仍入队认领步号；若为有效旧版本的确定结果（且未被新版本覆盖），按其真实旧版本号记录，
        # 使延迟晚到的旧失败在当前版本保持 stale(priorFailure) 阻塞，与同步执行严格一致且绝不认证新版本。
        if item is not None:
            enqueue_pending(session, item)
        if status in ("passed", "failed") and revision >= 0:
            _apply_result(
                session,
                key=resolved_key,
                label=resolved_label,
                revision=revision,
                seq=seq,
                sub=eff_sub,
                status=status,
                code=code,
                members=members_pairs,
                event_key=event_key,
                result_step=step,
                anon=anon,
                source=source,
                tree=tree,
                sem_key=resolved_sem_key,
                check_scope=resolved_scope,
                member_scopes=member_scopes,
            )
            _sync_verdict(session)
        return
    updated_cmd_label = True
    if status in ("passed", "failed"):
        _apply_result(
            session,
            key=resolved_key,
            label=resolved_label,
            revision=revision,
            seq=seq,
            sub=eff_sub,
            status=status,
            code=code,
            members=members_pairs,
            event_key=event_key,
            result_step=step,
            anon=anon,
            source=source,
            tree=tree,
            sem_key=resolved_sem_key,
            check_scope=resolved_scope,
            member_scopes=member_scopes,
        )
    else:
        target_entries = [(resolved_key, resolved_label, resolved_sem_key, resolved_scope)] if (group or check_key) else [
            (
                identity(part),
                command_label(part),
                semantic_identity(part),
                infer_check_scope(part) if (not dir_fp and resolved_key == root_identity) else {},
            )
            for part in commands
        ]
        # 全部条目均为被跳过的不可靠非必需 unknown 时，不覆写先前可靠通过记录的 lastTestCmd
        handled_any = False
        for key, label, part_sem_key, part_scope in target_entries:
            # 非必需检查以管道/分号/掩盖退出码等不可靠形式运行且未报错时，拒绝认证通过但不写入永久阻塞债
            if not reliable and status == "unknown" and key not in session["requiredChecks"]:
                continue
            handled_any = True
            # 较早调用的回调晚于更新的调用到达时，绝不覆盖更新证据
            if _superseded(session, key, revision, seq, sub=eff_sub):
                continue
            old = checks.get(key, {})
            if old.get("status") == "failed":
                # 保留既有失败状态（含跨版本先前的失败提示）不被 unknown 覆盖；新一次重跑由队列在落盘后通过 settle 覆盖
                continue
            if not _reserve_slot(session, key):
                break
            row_out: dict[str, Any] = {
                "name": label,
                "revision": revision,
                "exitCode": code,
                "status": status,
                "seq": seq,
            }
            eff_sem = part_sem_key or (str(old.get("semKey") or "") if isinstance(old, dict) else "")
            if eff_sem:
                row_out["semKey"] = eff_sem[:32]
            eff_scope = sanitize_check_scope(part_scope) or (
                sanitize_check_scope(old.get("checkScope")) if isinstance(old, dict) else {}
            )
            if eff_scope:
                row_out["checkScope"] = eff_scope
            if reason:
                row_out["reason"] = str(reason)[:48]
            if old.get("status") == "unknown" and old.get("hardBlock") is True:
                # 既有安全降级硬阻塞标记不得被普通 unknown 覆写抹除，仅可靠重跑拿到确定结果才清零
                row_out["hardBlock"] = True
            _set_sub(row_out, eff_sub)
            checks[key] = row_out
        if not handled_any:
            updated_cmd_label = False
    if item is not None:
        enqueue_pending(session, item)
    if updated_cmd_label:
        session["lastTestCmd"] = session["sessionLastTestCmd"] = command_label(command)
    _sync_verdict(session)


def _record_chain_pass(session: dict[str, Any], key: str, revision: int, seq: int, sub: int = 0) -> None:
    """记录同一组合检查在某源码版本下的最近一次完整通过序号。"""
    passes = session.get("chainPasses")
    if not isinstance(passes, dict):
        passes = session["chainPasses"] = {}
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    prev = passes.get(key)
    if isinstance(prev, dict):
        prev_rev = prev.get("rev", -1)
        prev_ord = rec_seq_key(prev) if type(prev.get("seq")) is int else (-1, 0)
        if prev_rev > revision or (prev_rev == revision and prev_ord >= (seq, eff_sub)):
            return
    if key not in passes and len(passes) >= MAX_CHAIN_PASSES:
        # 优先淘汰已无在途待对账或启动登记调用的旧组合，避免仍有旧调用未结算的组合通过记录被提前挤出
        active_keys = {
            it.get("key") for it in _queue(session) if isinstance(it, dict) and isinstance(it.get("key"), str)
        }
        for info in (session.get("calls") or {}).values():
            if isinstance(info, dict) and isinstance(info.get("ckey"), str) and info["ckey"]:
                active_keys.add(info["ckey"])
        victim = next((k for k in passes if k not in active_keys), None)
        passes.pop(victim if victim is not None else next(iter(passes)), None)
    cp: dict[str, Any] = {"rev": revision, "seq": seq}
    _set_sub(cp, eff_sub)
    passes[key] = cp


def _superseded(
    session: dict[str, Any],
    key: str,
    revision: int,
    seq: int,
    *,
    sub: int = 0,
    ignore_seq: int | None = None,
    ignore_sub: int = 0,
) -> bool:
    """判断检查项是否已有比该调用更新的证据：更新版本、同版本更晚结果、同组合更晚完整通过或更晚未结算调用。"""
    cur_ord = seq_key(seq, sub)
    ignore_ord = seq_key(ignore_seq, ignore_sub) if ignore_seq is not None else None
    old = session["checks"].get(key)
    if isinstance(old, dict):
        old_seq = old.get("seq")
        old_ord = rec_seq_key(old)
        # 撤销后无其他候选留下的 unknown(seq=0) 保守占位行，绝不压制后续到达的任意真实证据
        if not (old.get("status") == "unknown" and old_seq == 0):
            if old.get("revision", -1) > revision:
                return True
            if (
                old.get("revision") == revision
                and type(old_seq) is int
                and old_ord != ignore_ord
                and old_ord > cur_ord
            ):
                return True
    cpass = (session.get("chainPasses") or {}).get(key)
    if isinstance(cpass, dict):
        c_rev, c_seq = cpass.get("rev", -1), cpass.get("seq", -1)
        c_ord = rec_seq_key(cpass)
        if c_rev > revision or (
            c_rev == revision and type(c_seq) is int and c_ord != ignore_ord and c_ord > cur_ord
        ):
            return True
    # 账本外水位（含被撤销后降级的 unknown）同样是顺序下界：更早的迟到结果不得覆盖它
    ent = (session.get("evidenceFloor") or {}).get(key)
    if isinstance(ent, dict) and type(ent.get("rev")) is int and type(ent.get("seq")) is int:
        f_rev = ent["rev"]
        f_ord = rec_seq_key(ent)
        if f_rev > revision or (f_rev == revision and f_ord != ignore_ord and f_ord > cur_ord):
            return True
    return newer_pending_covers(session, key, seq, revision=revision, sub=sub)


def _evidence_log(session: dict[str, Any]) -> list[dict[str, Any]]:
    log = session.get("evidenceLog")
    if not isinstance(log, list):
        log = session["evidenceLog"] = []
    return log


def _evidence_floor(session: dict[str, Any]) -> dict[str, dict[str, Any]]:
    floor = session.get("evidenceFloor")
    if not isinstance(floor, dict):
        floor = session["evidenceFloor"] = {}
    return floor


def _floor_merge(session: dict[str, Any], key: str, cand: dict[str, Any]) -> None:
    """把账本外证据并入指定检查键的水位：按 (rev, seq, sub) 取较新者，同序号以后到者为准（改判/撤销后的再淘汰）。"""
    if not key:
        return
    floor = _evidence_floor(session)
    c_sub = int(cand.get("sub") or 0) if type(cand.get("sub")) is int and cand["sub"] > 0 else 0
    rank = (cand["rev"], cand["seq"], c_sub)
    prev = floor.get(key)
    if isinstance(prev, dict) and (prev.get("rev", -1), prev.get("seq", -1), int(prev.get("sub") or 0)) > rank:
        return
    floor.pop(key, None)
    entry: dict[str, Any] = {
        "rev": cand["rev"],
        "seq": cand["seq"],
        "kind": cand["kind"],
        "code": cand.get("code") if type(cand.get("code")) is int else None,
        "label": command_label(str(cand.get("label") or ""))[:120],
    }
    _set_sub(entry, c_sub)
    ekey = cand.get("ekey")
    if isinstance(ekey, str) and ekey:
        entry["ekey"] = ekey[:64]
    step_val = cand.get("step")
    if type(step_val) is int:
        entry["step"] = step_val
    if cand.get("anon") is True:
        entry["anon"] = True
    raw_members = cand.get("members")
    if isinstance(raw_members, (list, tuple)):
        mkeys = [str(mk)[:64] for mk in raw_members[:32] if isinstance(mk, str) and mk]
        if mkeys:
            entry["members"] = mkeys
    floor[key] = entry
    while len(floor) > MAX_EVIDENCE_FLOOR:
        # 水位表溢出：丢弃最旧的一条并标记历史不完整，此后撤销重算一律保守（绝不恢复通过）
        victim = min(floor, key=lambda k: (floor[k].get("rev", -1), floor[k].get("seq", -1), int(floor[k].get("sub") or 0)))
        floor.pop(victim, None)
        session["evidenceTruncated"] = True


def _record_candidates(rec: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """把一条账本记录展开为 (检查键, 候选证据)：自身键按状态/组合区分并保留调用键，组合通过另为每个成员生成成员通过。"""
    r_rev, r_seq = rec.get("rev"), rec.get("seq")
    if type(r_rev) is not int or type(r_seq) is not int or r_rev < 0 or r_seq <= 0:
        return []
    r_sub = rec.get("sub") if type(rec.get("sub")) is int and rec["sub"] > 0 else 0
    status = rec.get("status")
    members = rec.get("members") or []
    base: dict[str, Any] = {"rev": r_rev, "seq": r_seq, "sub": r_sub, "code": rec.get("code")}
    ekey = str(rec.get("ekey") or "")[:64]
    r_step = rec.get("step") if type(rec.get("step")) is int else None
    is_anon = rec.get("anon") is True
    out: list[tuple[str, dict[str, Any]]] = []
    key = rec.get("key")
    if isinstance(key, str) and key:
        if status == "failed":
            cand: dict[str, Any] = {**base, "kind": "direct_fail", "label": str(rec.get("label") or "")}
            if ekey:
                cand["ekey"] = ekey
            if r_step is not None:
                cand["step"] = r_step
            if is_anon:
                cand["anon"] = True
            out.append((key, cand))
        elif status == "passed":
            kind = "chain_pass" if members else "direct_pass"
            cand = {**base, "kind": kind, "label": str(rec.get("label") or "")}
            if ekey:
                cand["ekey"] = ekey
            if r_step is not None:
                cand["step"] = r_step
            if is_anon:
                cand["anon"] = True
            if members:
                cand["members"] = [m[0] for m in members if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]]
            out.append((key, cand))
    if status == "passed":
        for m in members:
            if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0] and m[0] != key:
                out.append((m[0], {**base, "kind": "member_pass", "label": str(m[1] or "")}))
    return out


def find_evidence_by_event_key(session: dict[str, Any], event_key: str) -> dict[str, Any] | None:
    """按脱敏调用键回查证据账本与账本外水位：无论是否滚出 settledCalls，均能定位原调用及其是否已终结。"""
    if not event_key:
        return None
    for rec in reversed(_evidence_log(session)):
        if isinstance(rec, dict) and rec.get("ekey") == event_key:
            members = [
                m[0] for m in (rec.get("members") or [])
                if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]
            ]
            out: dict[str, Any] = {
                "rev": rec["rev"],
                "seq": rec["seq"],
                "ok": rec.get("status") == "passed" and not rec.get("cancelled"),
                "key": str(rec.get("key") or ""),
                "members": members,
                "label": str(rec.get("label") or ""),
            }
            if type(rec.get("sub")) is int and rec["sub"] > 0:
                out["sub"] = rec["sub"]
            return out
    for key, ent in _evidence_floor(session).items():
        if isinstance(ent, dict) and ent.get("ekey") == event_key:
            out = {
                "rev": ent["rev"],
                "seq": ent["seq"],
                "ok": ent.get("kind") in ("direct_pass", "chain_pass"),
                "key": str(key),
                "members": [str(mk) for mk in (ent.get("members") or []) if isinstance(mk, str) and mk],
                "label": str(ent.get("label") or ""),
            }
            if type(ent.get("sub")) is int and ent["sub"] > 0:
                out["sub"] = ent["sub"]
            return out
    return None


def find_evidence_by_step(
    session: dict[str, Any],
    *,
    step: int,
    check_key: str,
    event_key: str = "",
    require_unclaimed_ekey: bool = False,
    anon_only: bool = False,
) -> dict[str, Any] | None:
    """按精确结果步号与检查键回查证据账本和账本外水位（用于省略 callId、反向补 ID 或旧会话精确步号定位）。"""
    if type(step) is not int or not check_key:
        return None
    for rec in reversed(_evidence_log(session)):
        if (
            isinstance(rec, dict)
            and rec.get("key") == check_key
            and rec.get("step") == step
        ):
            rec_anon = rec.get("anon") is True
            if anon_only and not rec_anon:
                continue
            ek = rec.get("ekey")
            if require_unclaimed_ekey and not rec_anon and isinstance(ek, str) and ek and ek != event_key:
                continue
            members = [
                m[0] for m in (rec.get("members") or [])
                if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]
            ]
            out: dict[str, Any] = {
                "rev": rec["rev"],
                "seq": rec["seq"],
                "ok": rec.get("status") == "passed" and not rec.get("cancelled"),
                "key": check_key,
                "members": members,
                "label": str(rec.get("label") or ""),
            }
            if type(rec.get("sub")) is int and rec["sub"] > 0:
                out["sub"] = rec["sub"]
            if isinstance(ek, str) and ek:
                out["ekey"] = ek
            if rec_anon:
                out["anon"] = True
            return out
    ent = _evidence_floor(session).get(check_key)
    if isinstance(ent, dict) and ent.get("step") == step:
        ent_anon = ent.get("anon") is True
        if anon_only and not ent_anon:
            return None
        ek = ent.get("ekey")
        if not (require_unclaimed_ekey and not ent_anon and isinstance(ek, str) and ek and ek != event_key):
            out = {
                "rev": ent["rev"],
                "seq": ent["seq"],
                "ok": ent.get("kind") in ("direct_pass", "chain_pass"),
                "key": check_key,
                "members": [str(mk) for mk in (ent.get("members") or []) if isinstance(mk, str) and mk],
                "label": str(ent.get("label") or ""),
            }
            if type(ent.get("sub")) is int and ent["sub"] > 0:
                out["sub"] = ent["sub"]
            if isinstance(ek, str) and ek:
                out["ekey"] = ek
            if ent_anon:
                out["anon"] = True
            return out
    return None


def find_unclaimed_legacy_pass(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...],
    label: str,
    event_key: str,
    claimed_seqs: set[tuple[int, int]],
    has_later_failure: bool | None = None,
) -> dict[str, Any] | None:
    """旧会话升级兼容：定位同检查键下未绑定任何 ekey 且未被其他调用认领的旧版通过证据，绝不误伤新版带 ekey 记录。

    存在多条候选时结合账本失败位置与 transcript 失败顺序消歧；仍不可唯一区分时保守返回最新候选并标记 ambiguous，
    由撤销逻辑将其降级为待复验，绝不凭先后猜选最早一条导致已取消测试错误放行。
    """
    if not check_key:
        return None
    candidates: dict[tuple[int, int], dict[str, Any]] = {}
    fail_ranks: list[tuple[int, int]] = []
    for rec in _evidence_log(session):
        if not (isinstance(rec, dict) and rec.get("key") == check_key and not rec.get("cancelled")):
            continue
        if type(rec.get("rev")) is not int or type(rec.get("seq")) is not int:
            continue
        rank = (rec["rev"], rec["seq"])
        if rec.get("status") == "failed":
            fail_ranks.append(rank)
            continue
        if rec.get("status") == "passed" and not rec.get("ekey"):
            if rank in claimed_seqs:
                continue
            members = [
                m[0] for m in (rec.get("members") or [])
                if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]
            ] or list(member_keys)
            candidates[rank] = {
                "rev": rec["rev"], "seq": rec["seq"], "ok": True,
                "key": check_key, "members": members, "label": str(rec.get("label") or label),
            }
    ent = _evidence_floor(session).get(check_key)
    if (
        isinstance(ent, dict)
        and ent.get("kind") in ("direct_pass", "chain_pass")
        and not ent.get("ekey")
        and type(ent.get("rev")) is int
        and type(ent.get("seq")) is int
    ):
        rank = (ent["rev"], ent["seq"])
        if rank not in claimed_seqs and rank not in candidates:
            members = [str(mk) for mk in (ent.get("members") or []) if isinstance(mk, str) and mk] or list(member_keys)
            candidates[rank] = {
                "rev": ent["rev"], "seq": ent["seq"], "ok": True,
                "key": check_key, "members": members, "label": str(ent.get("label") or label),
            }
    row = (session.get("checks") or {}).get(check_key)
    if (
        isinstance(row, dict)
        and row.get("status") == "passed"
        and type(row.get("revision")) is int
        and type(row.get("seq")) is int
        and row["seq"] > 0
        and not has_other_ekey_for_seq(session, row["seq"], event_key)
    ):
        rank = (row["revision"], row["seq"])
        if rank not in claimed_seqs and rank not in candidates:
            candidates[rank] = {
                "rev": row["revision"], "seq": row["seq"], "ok": True,
                "key": check_key, "members": list(member_keys), "label": str(row.get("name") or label),
            }
    cpass = (session.get("chainPasses") or {}).get(check_key)
    if (
        isinstance(cpass, dict)
        and type(cpass.get("rev")) is int
        and type(cpass.get("seq")) is int
        and cpass["seq"] > 0
        and not has_other_ekey_for_seq(session, cpass["seq"], event_key)
    ):
        rank = (cpass["rev"], cpass["seq"])
        if rank not in claimed_seqs and rank not in candidates:
            candidates[rank] = {
                "rev": cpass["rev"], "seq": cpass["seq"], "ok": True,
                "key": check_key, "members": list(member_keys), "label": label,
            }
    if not candidates:
        return None
    if len(candidates) == 1:
        return next(iter(candidates.values()))
    # 多条旧通过候选：结合同检查键夹心失败记录与日志时序消歧
    if fail_ranks and has_later_failure is not None:
        if has_later_failure is False:
            # 取消步号之后无任何失败行：必然晚于最近失败记录
            max_fail = max(fail_ranks)
            filtered = {r: v for r, v in candidates.items() if r > max_fail}
            if len(filtered) == 1:
                return next(iter(filtered.values()))
            if filtered:
                candidates = filtered
        else:
            # 取消步号之后明确存在失败行：必然早于失败记录
            min_fail = min(fail_ranks)
            filtered = {r: v for r, v in candidates.items() if r < min_fail}
            if len(filtered) == 1:
                return next(iter(filtered.values()))
            if filtered:
                candidates = filtered
    # 仍有多条无法唯一区分：保守选择最新候选并标记 ambiguous，由撤销流程降级为待复验
    picked = max(candidates)
    out = dict(candidates[picked])
    if len(candidates) > 1:
        out["ambiguous"] = True
    return out


def has_other_ekey_for_seq(
    session: dict[str, Any], seq: int, event_key: str, *, sub: int = 0
) -> bool:
    """判断指定序号是否已明确绑定了另一个不同的调用键（用于旧会话无 ekey 匹配时避免误伤新版同名记录）。"""
    if type(seq) is not int or seq <= 0:
        return False
    target_ord = seq_key(seq, sub)
    for rec in _evidence_log(session):
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            ek = rec.get("ekey")
            return bool(isinstance(ek, str) and ek and ek != event_key)
    for ent in _evidence_floor(session).values():
        if isinstance(ent, dict) and rec_seq_key(ent) == target_ord:
            ek = ent.get("ekey")
            if isinstance(ek, str) and ek and ek != event_key:
                return True
    return False


def has_other_step_for_seq(
    session: dict[str, Any], seq: int, step: int, *, sub: int = 0
) -> bool:
    """判断指定序号是否已明确绑定了另一个不同的结果步号（用于省略 callId 回调时不误撤不同步号记录）。"""
    if type(seq) is not int or seq <= 0 or type(step) is not int:
        return False
    target_ord = seq_key(seq, sub)
    for rec in _evidence_log(session):
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            rs = rec.get("step")
            return type(rs) is int and rs != step
    for ent in _evidence_floor(session).values():
        if isinstance(ent, dict) and rec_seq_key(ent) == target_ord:
            rs = ent.get("step")
            if type(rs) is int and rs != step:
                return True
    return False


def _evict_to_floor(session: dict[str, Any], rec: Any) -> None:
    """账本淘汰记录时把其有效证据并入账本外水位；已取消记录不再构成证据，但同步保留其调用键防迟到重放。"""
    if not isinstance(rec, dict):
        return
    if rec.get("cancelled"):
        ekey = rec.get("ekey")
        if isinstance(ekey, str) and ekey:
            cancelled = session.get("cancelledCalls")
            if not isinstance(cancelled, list):
                cancelled = session["cancelledCalls"] = []
            ek = ekey[:64]
            if ek in cancelled:
                cancelled.remove(ek)
            cancelled.append(ek)
            if len(cancelled) > 256:
                del cancelled[:-256]
            c_entries = session.get("cancelledEntries")
            if not isinstance(c_entries, list):
                c_entries = session["cancelledEntries"] = []
            if not any(isinstance(e, dict) and e.get("ekey") == ek for e in c_entries):
                ce: dict[str, Any] = {
                    "ekey": ek,
                    "hasId": rec.get("anon") is not True,
                    "isCheck": True,
                }
                if type(rec.get("step")) is int:
                    ce["step"] = rec["step"]
                c_entries.append(ce)
        return
    for key, cand in _record_candidates(rec):
        _floor_merge(session, key, cand)


def _taint_floor(
    session: dict[str, Any], keys: list[str] | tuple[str, ...], revision: int, seq: int, sub: int = 0
) -> bool:
    """被撤销或改判的调用若正是某键的账本外水位，则该键已无法证明次新证据：水位降级为 unknown。"""
    floor = _evidence_floor(session)
    target_ord = seq_key(seq, sub)
    hit = False
    for key in keys:
        ent = floor.get(key)
        if isinstance(ent, dict) and ent.get("rev") == revision and rec_seq_key(ent) == target_ord:
            ent.update(kind="unknown", code=None)
            hit = True
    return hit


def seed_evidence_floor(
    session: dict[str, Any],
    *,
    had_ledger: bool = False,
    raw_ledger_len: int = 0,
) -> None:
    """旧会话迁移：以未进入证据账本的既有确定检查行与组合通过水位播种账本外水位，保证升级后撤销可恢复原状态。

    - 已存在于 evidenceLog 中的 (key, rev, seq) 不重复播种，避免第九轮升级后污染水位遮蔽账本内更早记录；
    - 对应在途 pendingReconciles 的 unknown 检查项不视为确定证据，避免取消在途调用时残留幽灵 unknown；
    - 旧会话曾满载（账本/检查表/组合通过表触顶或溢出）时标记 evidenceTruncated，撤销重算保持保守。
    """
    in_ledger: set[tuple[str, int, int]] = set()
    for rec in _evidence_log(session):
        if not isinstance(rec, dict) or rec.get("cancelled"):
            continue
        for c_key, cand in _record_candidates(rec):
            in_ledger.add((c_key, cand["rev"], cand["seq"]))
    pending_pairs = {
        (it.get("key"), it.get("seq"))
        for it in _queue(session)
        if isinstance(it, dict) and isinstance(it.get("key"), str) and type(it.get("seq")) is int
    }
    for key, entry in (session.get("checks") or {}).items():
        if not (isinstance(key, str) and key and isinstance(entry, dict)):
            continue
        rev = entry.get("revision")
        if type(rev) is not int or rev < 0:
            continue
        seq = entry.get("seq")
        seq = seq if type(seq) is int and seq >= 0 else 0
        if (key, rev, seq) in in_ledger:
            continue
        status = entry.get("status")
        if status == "unknown" and (key, seq) in pending_pairs:
            continue
        kind = {"failed": "direct_fail", "passed": "direct_pass"}.get(status, "unknown")
        _floor_merge(session, key, {"rev": rev, "seq": seq, "kind": kind,
                                    "code": entry.get("exitCode"), "label": entry.get("name") or ""})
    for key, cpass in (session.get("chainPasses") or {}).items():
        if (isinstance(key, str) and key and isinstance(cpass, dict)
                and type(cpass.get("rev")) is int and type(cpass.get("seq")) is int and cpass["rev"] >= 0):
            if (key, cpass["rev"], cpass["seq"]) in in_ledger:
                continue
            prev = _evidence_floor(session).get(key)
            if isinstance(prev, dict) and (prev["rev"], prev["seq"]) >= (cpass["rev"], cpass["seq"]):
                continue
            _floor_merge(session, key, {"rev": cpass["rev"], "seq": cpass["seq"], "kind": "chain_pass",
                                        "code": None, "label": ""})
    if (
        len(session.get("checks") or {}) >= MAX_CHECKS
        or session.get("checksOverflow")
        or len(session.get("chainPasses") or {}) >= MAX_CHAIN_PASSES
        or (had_ledger and raw_ledger_len >= MAX_EVIDENCE_LOG)
    ):
        # 旧会话检查表、组合通过表或账本曾满载时，无法证明历史未丢失过被覆盖的失败
        session["evidenceTruncated"] = True


def _record_evidence(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    sub: int = 0,
    status: str,
    code: int | None,
    members: list[list[str]] | tuple[list[str], ...] = (),
    cancelled: bool = False,
    event_key: str = "",
    result_step: int | None = None,
    anon: bool = False,
    source: str = "",
    tree: dict[str, Any] | None = None,
) -> None:
    """将脱敏确定结果写入证据账本（即便当前被更新证据覆盖也记录，供后续撤销/改判重算）。"""
    if revision < 0 or type(seq) is not int or seq <= 0 or not key or status not in ("passed", "failed"):
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    clean_members = (
        [[str(m[0])[:64], command_label(str(m[1]))[:120]] for m in members[:32]]
        if status == "passed" and members
        else []
    )
    entry: dict[str, Any] = {
        "seq": seq,
        "rev": revision,
        "key": str(key)[:64],
        "status": status,
        "code": code if (code is None or type(code) is int) else None,
        "label": command_label(label)[:120],
        "members": clean_members,
        "cancelled": bool(cancelled),
    }
    _set_sub(entry, eff_sub)
    if event_key:
        entry["ekey"] = str(event_key)[:64]
    if type(result_step) is int:
        entry["step"] = result_step
    if anon:
        entry["anon"] = True
    log = _evidence_log(session)
    target_ord = (seq, eff_sub)
    for idx, rec in enumerate(log):
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            if "ekey" not in entry and isinstance(rec.get("ekey"), str) and rec["ekey"]:
                entry["ekey"] = rec["ekey"][:64]
            if "step" not in entry and type(rec.get("step")) is int:
                entry["step"] = rec["step"]
            if "anon" not in entry and rec.get("anon") is True:
                entry["anon"] = True
            log[idx] = entry
            return
    log.append(entry)
    if len(log) > MAX_EVIDENCE_LOG:
        for old in log[:-MAX_EVIDENCE_LOG]:
            _evict_to_floor(session, old)
        del log[:-MAX_EVIDENCE_LOG]


def _build_check_row(
    *,
    name: str,
    revision: int,
    exit_code: int | None,
    status: str,
    seq: int,
    checked_at: int,
    sub: int,
    sem_key: str = "",
    source: str = "",
    tree: dict[str, Any] | None = None,
    check_scope: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """统一构造确定检查结果的 checks 行并附加可选元数据与工作树摘要。"""
    row: dict[str, Any] = {
        "name": name,
        "revision": revision,
        "exitCode": exit_code,
        "status": status,
        "seq": seq,
        "checkedAt": checked_at,
    }
    if sem_key:
        row["semKey"] = sem_key[:32]
    clean_scope = sanitize_check_scope(check_scope)
    if clean_scope:
        row["checkScope"] = clean_scope
    if source:
        row["source"] = str(source)[:32]
    if tree is not None:
        _attach_tree_meta(row, tree)
    _set_sub(row, sub)
    return row


def _apply_result(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    sub: int = 0,
    status: str,
    code: int | None,
    members: list[list[str]] | tuple[list[str], ...] = (),
    event_key: str = "",
    result_step: int | None = None,
    anon: bool = False,
    source: str = "",
    tree: dict[str, Any] | None = None,
    sem_key: str = "",
    check_scope: dict[str, Any] | None = None,
    member_scopes: dict[str, dict[str, Any]] | None = None,
) -> None:
    """即时回调与日志延迟回填共用的确定结果写回逻辑：有效版本按 (revision, seq, sub) 全序竞争，旧版通过不补建检查项但记录通过水位。"""
    if revision < 0:
        return
    now_ts = int(time.time())
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    _record_evidence(
        session,
        key=key,
        label=label,
        revision=revision,
        seq=seq,
        sub=eff_sub,
        status=status,
        code=code,
        members=members,
        event_key=event_key,
        result_step=result_step,
        anon=anon,
    )
    checks = session["checks"]
    if status == "passed" and members:
        # 组合检查完整通过：若组合键本身是必需检查则保留通过行（不移除）；否则仅在无更新证据且不覆盖更新版硬阻塞时移除占位
        old_grp = checks.get(key)
        grp_newer_hard = (
            isinstance(old_grp, dict)
            and old_grp.get("status") == "unknown"
            and old_grp.get("hardBlock") is True
            and old_grp.get("revision", -1) > revision
        )
        if not grp_newer_hard and not _superseded(session, key, revision, seq, sub=eff_sub):
            if key in session["requiredChecks"]:
                if revision == session["revision"] or (
                    isinstance(old_grp, dict)
                    and (
                        old_grp.get("revision", -1) <= revision
                        or (old_grp.get("status") == "unknown" and old_grp.get("seq") == 0 and not old_grp.get("hardBlock"))
                    )
                ):
                    if _reserve_slot(session, key):
                        checks[key] = _build_check_row(
                            name=label or (old_grp.get("name") if isinstance(old_grp, dict) else "") or "",
                            revision=revision,
                            exit_code=code,
                            status="passed",
                            seq=seq,
                            checked_at=now_ts,
                            sub=eff_sub,
                            sem_key=sem_key,
                            source=source,
                            tree=tree,
                            check_scope=check_scope or (old_grp.get("checkScope") if isinstance(old_grp, dict) else None),
                        )
            else:
                checks.pop(key, None)
        _record_chain_pass(session, key, revision, seq, eff_sub)
        for m_key, m_label in members:
            if _superseded(session, m_key, revision, seq, sub=eff_sub):
                continue
            old_m = checks.get(m_key)
            if revision != session["revision"] and not (
                isinstance(old_m, dict)
                and (old_m.get("revision", -1) <= revision
                     or (old_m.get("status") == "unknown" and old_m.get("seq") == 0 and not old_m.get("hardBlock")))
            ):
                # 旧版通过不为当前版本补建成员条目（保持 untested），也不覆盖更新版本的硬阻塞占位
                _record_chain_pass(session, m_key, revision, seq, eff_sub)
                continue
            if not _reserve_slot(session, m_key):
                continue
            m_scope = (member_scopes or {}).get(m_key) if isinstance(member_scopes, dict) else None
            if not m_scope and isinstance(old_m, dict):
                m_scope = old_m.get("checkScope")
            checks[m_key] = _build_check_row(
                name=command_label(m_label),
                revision=revision,
                exit_code=code,
                status="passed",
                seq=seq,
                checked_at=now_ts,
                sub=eff_sub,
                source=source,
                tree=tree,
                check_scope=m_scope,
            )
    elif not _superseded(session, key, revision, seq, sub=eff_sub):
        entry = checks.get(key)
        if isinstance(entry, dict) and (
            entry.get("revision", -1) <= revision
            or (entry.get("status") == "unknown" and entry.get("seq") == 0
                and (status == "failed" or not entry.get("hardBlock")))
        ):
            # 有效较新版本（如 r2 覆写 r1）、同版本更新或撤销兜底占位均直接覆盖；当前版本投影层会将其隔离为 stale
            entry.update(name=label or entry.get("name") or "",
                         revision=revision, exitCode=code, status=status, seq=seq, checkedAt=now_ts)
            if sem_key:
                entry["semKey"] = sem_key[:32]
            clean_scope = sanitize_check_scope(check_scope)
            if clean_scope:
                entry["checkScope"] = clean_scope
            if source:
                entry["source"] = str(source)[:32]
            else:
                entry.pop("source", None)
            entry.pop("hardBlock", None)
            entry.pop("reason", None)
            _attach_tree_meta(entry, tree if status == "passed" else None, clear=True)
            _set_sub(entry, eff_sub)
        elif entry is None:
            if revision == session["revision"] or status == "failed":
                # 当前版本结果及有效旧版本延迟失败均按真实版本号落盘（旧版本失败显示为 stale + priorFailure）
                if _reserve_slot(session, key):
                    checks[key] = _build_check_row(
                        name=label,
                        revision=revision,
                        exit_code=code,
                        status=status,
                        seq=seq,
                        checked_at=now_ts,
                        sub=eff_sub,
                        sem_key=sem_key,
                        source=source,
                        tree=tree if status == "passed" else None,
                        check_scope=check_scope,
                    )
            else:
                # 旧版本单项通过无既有条目时不补建 checks（避免把 untested 改成 stale），仅登记通过水位抵消更早的旧失败
                _record_chain_pass(session, key, revision, seq, eff_sub)


def _best_evidence_for_key(session: dict[str, Any], key: str) -> dict[str, Any] | None:
    """在脱敏证据账本中检索指定检查键的最新有效（未取消）候选，按 (rev, seq, sub) 取最大者。"""
    best: dict[str, Any] | None = None
    best_rank = (-1, -1, -1)
    for rec in _evidence_log(session):
        if not isinstance(rec, dict) or rec.get("cancelled"):
            continue
        for c_key, cand in _record_candidates(rec):
            if c_key != key:
                continue
            rank = (cand["rev"], cand["seq"], int(cand.get("sub") or 0))
            if rank > best_rank:
                best = cand
                best_rank = rank
    # 账本外水位（已淘汰或迁移自旧会话的证据）仅在严格更新时胜出；同序号以账本内记录为准
    ent = _evidence_floor(session).get(key)
    if (isinstance(ent, dict) and type(ent.get("rev")) is int and type(ent.get("seq")) is int
            and ent.get("kind") in FLOOR_KINDS
            and (ent["rev"], ent["seq"], int(ent.get("sub") or 0)) > best_rank):
        best = {"kind": ent["kind"], "rev": ent["rev"], "seq": ent["seq"], "sub": int(ent.get("sub") or 0),
                "code": ent.get("code"), "label": str(ent.get("label") or "")}
    return best


def _write_pending_unknown_row(
    session: dict[str, Any],
    key: str,
    latest_pending: dict[str, Any],
    *,
    cur_rev: int,
    old: Any,
    hard_block: bool,
    fallback_name: str = "",
) -> None:
    """将最新待对账检查项写回为 checks 中的 unknown 占位行。"""
    if not _reserve_slot(session, key):
        return
    p_row: dict[str, Any] = {
        "name": command_label(str(latest_pending.get("label") or ""))
        or (old.get("name") if isinstance(old, dict) else "")
        or fallback_name
        or "",
        "revision": int(latest_pending.get("revision") or cur_rev),
        "exitCode": None,
        "status": "unknown",
        "seq": latest_pending["seq"],
    }
    if hard_block:
        p_row["hardBlock"] = True
    _set_sub(p_row, int(latest_pending.get("sub") or 0))
    session["checks"][key] = p_row


def _build_recomputed_row(
    *,
    name: str,
    revision: int,
    exit_code: int | None,
    status: str,
    seq: int,
    sub: int,
) -> dict[str, Any]:
    """构造重算后的 checks 确定态条目。"""
    row: dict[str, Any] = {
        "name": name,
        "revision": revision,
        "exitCode": exit_code,
        "status": status,
        "seq": seq,
    }
    _set_sub(row, sub)
    return row


def _merge_unknown_floor(
    session: dict[str, Any],
    key: str,
    *,
    rev: Any,
    seq: Any,
    sub: int,
    label: str,
    ekey: str = "",
) -> None:
    """在版本号与序号合法时将 unknown 阻塞水位并入 evidenceFloor。"""
    if type(rev) is int and rev >= 0 and type(seq) is int and seq > 0:
        floor_cand: dict[str, Any] = {
            "rev": rev,
            "seq": seq,
            "sub": sub,
            "kind": "unknown",
            "code": None,
            "label": label,
        }
        if ekey:
            floor_cand["ekey"] = ekey
        _floor_merge(session, key, floor_cand)


def _recompute_single_key(
    session: dict[str, Any],
    key: str,
    *,
    checks: dict[str, Any],
    passes: dict[str, Any],
    cur_rev: int,
    revoked_rev: int | None,
    revoked_seq: int | None,
    revoked_sub: int,
    revoked_ord: tuple[int, int] | None,
    ledger_complete: bool,
    fallback_labels: dict[str, str] | None,
    revoked_key: str,
    revoked_ekey: str,
) -> None:
    """按 (rev, seq, sub) 全序重算单个检查键的最终状态与通过水位。"""
    winner = _best_evidence_for_key(session, key)
    old = checks.get(key)
    is_revoked_entry = (
        isinstance(old, dict)
        and revoked_rev is not None
        and revoked_ord is not None
        and old.get("revision") == revoked_rev
        and rec_seq_key(old) == revoked_ord
    )
    old_is_placeholder = isinstance(old, dict) and old.get("status") == "unknown" and old.get("seq") == 0
    old_hard_block = isinstance(old, dict) and old.get("status") == "unknown" and old.get("hardBlock") is True
    pending_for_key = [
        it for it in _queue(session)
        if isinstance(it, dict) and it.get("key") == key and type(it.get("seq")) is int
    ]
    latest_pending = (
        max(pending_for_key, key=lambda it: (int(it.get("revision") or 0), *rec_seq_key(it)))
        if pending_for_key
        else None
    )
    if winner is not None and session.get("evidenceTruncated") and winner["kind"] != "direct_fail":
        # 历史已截断：无法证明已丢弃的水位中没有更新失败，通过类候选一律按 unknown 保守处理
        winner = {**winner, "kind": "unknown"}
    if winner is not None and winner["kind"] == "unknown":
        # 账本外水位已失效（被撤销/改判）或历史截断：保持阻塞的 unknown，直至同范围重跑
        passes.pop(key, None)
        w_rank = (winner["rev"], winner["seq"], int(winner.get("sub") or 0))
        replaceable = (
            old is None
            or is_revoked_entry
            or old_is_placeholder
            or (isinstance(old, dict)
                and (old.get("revision", -1), *rec_seq_key(old)) <= w_rank)
        )
        fb_label = command_label(str((fallback_labels or {}).get(key) or ""))
        req_label = command_label(str((session.get("requiredChecks") or {}).get(key) or ""))
        if latest_pending is not None and (
            is_revoked_entry
            or old is None
            or old_is_placeholder
            or (replaceable and (int(latest_pending.get("revision") or cur_rev), *rec_seq_key(latest_pending)) >= w_rank)
        ):
            _write_pending_unknown_row(
                session,
                key,
                latest_pending,
                cur_rev=cur_rev,
                old=old,
                hard_block=True,
                fallback_name=fb_label or req_label,
            )
            return
        if replaceable and _reserve_slot(session, key):
            checks[key] = {
                "name": command_label(winner["label"])
                or (old.get("name") if isinstance(old, dict) else "")
                or fb_label
                or req_label
                or (command_label(str(latest_pending.get("label") or "")) if latest_pending else "")
                or "",
                "revision": max(int(winner["rev"]), int(old.get("revision", -1)) if isinstance(old, dict) else -1),
                "exitCode": None,
                "status": "unknown",
                "seq": 0,
                "hardBlock": True,
            }
        return
    if winner is None:
        passes.pop(key, None)
        if latest_pending is not None and (is_revoked_entry or old is None or old_is_placeholder):
            _write_pending_unknown_row(
                session,
                key,
                latest_pending,
                cur_rev=cur_rev,
                old=old,
                hard_block=bool(old_hard_block or not ledger_complete),
            )
        elif is_revoked_entry and old.get("status") in ("passed", "unknown"):
            if ledger_complete and not old_hard_block:
                # 账本未满、无待对账项且完整包含被撤销记录：无候选等价于该调用从未生效，移除撤销行（必需项回到 untested）
                checks.pop(key, None)
            else:
                # 账本满载、旧会话缺历史或原本已处硬阻塞降级态：保守退化为 unknown(seq=0, hardBlock=True)
                old.update(exitCode=None, status="unknown", seq=0, hardBlock=True)
                old.pop("sub", None)
                _merge_unknown_floor(
                    session,
                    key,
                    rev=revoked_rev,
                    seq=revoked_seq,
                    sub=revoked_sub,
                    label=old.get("name") or "",
                    ekey=revoked_ekey if (revoked_ekey and (not revoked_key or key == revoked_key)) else "",
                )
        elif old is None and not ledger_complete and revoked_key and key == revoked_key:
            # 被撤销的整组通过曾移除组合行，而历史不完整无法找回原组合证据：
            # 保留组合键的阻塞 unknown 并记录 (revoked_rev, revoked_seq, revoked_sub) 下界，拒绝更早成功，仅允许更新的同目录整组复验解除
            blocked_name = (
                command_label(str((fallback_labels or {}).get(key) or ""))
                or command_label(str((session.get("requiredChecks") or {}).get(key) or ""))
            )
            blocked_rev = revoked_rev if type(revoked_rev) is int else cur_rev
            if _reserve_slot(session, key):
                checks[key] = {
                    "name": blocked_name,
                    "revision": blocked_rev,
                    "exitCode": None,
                    "status": "unknown",
                    "seq": 0,
                    "hardBlock": True,
                }
            _merge_unknown_floor(
                session,
                key,
                rev=revoked_rev,
                seq=revoked_seq,
                sub=revoked_sub,
                label=blocked_name,
                ekey=revoked_ekey,
            )
        return

    w_kind = winner["kind"]
    w_rev = winner["rev"]
    w_seq = winner["seq"]
    w_sub = int(winner.get("sub") or 0)
    w_code = winner["code"]
    w_label = command_label(winner["label"])
    can_replace_old = (
        old is None
        or is_revoked_entry
        or old_is_placeholder
        or (isinstance(old, dict) and (old.get("revision", -1), *rec_seq_key(old)) <= (w_rev, w_seq, w_sub))
    )
    if w_kind == "direct_fail":
        passes.pop(key, None)
        if can_replace_old and _reserve_slot(session, key):
            checks[key] = _build_recomputed_row(
                name=w_label or (old.get("name") if isinstance(old, dict) else "") or "",
                revision=w_rev,
                exit_code=w_code,
                status="failed",
                seq=w_seq,
                sub=w_sub,
            )
        return

    if newer_pending_covers(session, key, w_seq, revision=w_rev, sub=w_sub):
        passes.pop(key, None)
        if latest_pending is not None and (is_revoked_entry or old is None or old_is_placeholder):
            _write_pending_unknown_row(
                session,
                key,
                latest_pending,
                cur_rev=cur_rev,
                old=old,
                hard_block=bool(old_hard_block or not ledger_complete),
            )
        elif is_revoked_entry and old.get("status") in ("passed", "unknown"):
            old_rev = old.get("revision", -1)
            old_seq, old_sub = rec_seq_key(old)
            old.update(exitCode=None, status="unknown", seq=0)
            if old_hard_block or not ledger_complete:
                old["hardBlock"] = True
                f_rev = revoked_rev if (type(revoked_rev) is int and revoked_rev >= 0) else old_rev
                f_seq = revoked_seq if (type(revoked_seq) is int and revoked_seq > 0) else old_seq
                f_sub = revoked_sub if (type(revoked_seq) is int and revoked_seq > 0) else old_sub
                _merge_unknown_floor(
                    session,
                    key,
                    rev=f_rev,
                    seq=f_seq,
                    sub=f_sub,
                    label=old.get("name") or "",
                )
            old.pop("sub", None)
        return

    # 既有硬阻塞占位（含 seq=0 降级占位）不得被不晚于它的历史通过记录覆盖恢复
    if old_hard_block and isinstance(old, dict) and (
        (old_is_placeholder and w_rev <= old.get("revision", -1))
        or (w_rev, w_seq, w_sub) <= (old.get("revision", -1), *rec_seq_key(old))
    ):
        passes.pop(key, None)
        if is_revoked_entry:
            old_rev = old.get("revision", -1)
            old_seq, old_sub = rec_seq_key(old)
            old.update(exitCode=None, status="unknown", seq=0, hardBlock=True)
            old.pop("sub", None)
            _merge_unknown_floor(
                session,
                key,
                rev=old_rev,
                seq=old_seq,
                sub=old_sub,
                label=old.get("name") or "",
            )
        return

    if w_kind == "chain_pass":
        if key in session["requiredChecks"]:
            if can_replace_old:
                if w_rev == cur_rev and _reserve_slot(session, key):
                    checks[key] = _build_recomputed_row(
                        name=w_label or (old.get("name") if isinstance(old, dict) else "") or "",
                        revision=w_rev,
                        exit_code=w_code,
                        status="passed",
                        seq=w_seq,
                        sub=w_sub,
                    )
                elif w_rev != cur_rev and isinstance(old, dict):
                    checks[key] = _build_recomputed_row(
                        name=w_label or old.get("name") or "",
                        revision=w_rev,
                        exit_code=w_code,
                        status="passed",
                        seq=w_seq,
                        sub=w_sub,
                    )
        elif can_replace_old:
            checks.pop(key, None)
        passes.pop(key, None)
        _record_chain_pass(session, key, w_rev, w_seq, w_sub)
        return

    # 单项通过或组合成员通过
    if w_rev == cur_rev:
        passes.pop(key, None)
        if can_replace_old and _reserve_slot(session, key):
            checks[key] = _build_recomputed_row(
                name=w_label or (old.get("name") if isinstance(old, dict) else "") or "",
                revision=w_rev,
                exit_code=w_code,
                status="passed",
                seq=w_seq,
                sub=w_sub,
            )
    else:
        # 旧版本通过：原本已有检查项被撤销时回退显示为 stale，从未建行时仅写通过水位不凭空新建
        if isinstance(old, dict) and can_replace_old:
            passes.pop(key, None)
            checks[key] = _build_recomputed_row(
                name=w_label or old.get("name") or "",
                revision=w_rev,
                exit_code=w_code,
                status="passed",
                seq=w_seq,
                sub=w_sub,
            )
        elif old is None:
            passes.pop(key, None)
            _record_chain_pass(session, key, w_rev, w_seq, w_sub)


def _recompute_keys(
    session: dict[str, Any],
    keys: list[str] | tuple[str, ...],
    *,
    revoked_rev: int | None = None,
    revoked_seq: int | None = None,
    revoked_sub: int = 0,
    ledger_complete: bool = False,
    fallback_labels: dict[str, str] | None = None,
    revoked_key: str = "",
    revoked_ekey: str = "",
) -> None:
    """撤销、改判或改绑后，基于证据账本按 (rev, seq, sub) 全序重算受影响检查键（组合键 ∪ 成员键）的最终状态与通过水位。"""
    checks = session["checks"]
    passes = session.get("chainPasses")
    if not isinstance(passes, dict):
        passes = session["chainPasses"] = {}
    cur_rev = session["revision"]
    revoked_ord = seq_key(revoked_seq, revoked_sub) if revoked_seq is not None else None
    for key in dict.fromkeys(k for k in keys if isinstance(k, str) and k):
        _recompute_single_key(
            session,
            key,
            checks=checks,
            passes=passes,
            cur_rev=cur_rev,
            revoked_rev=revoked_rev,
            revoked_seq=revoked_seq,
            revoked_sub=revoked_sub,
            revoked_ord=revoked_ord,
            ledger_complete=ledger_complete,
            fallback_labels=fallback_labels,
            revoked_key=revoked_key,
            revoked_ekey=revoked_ekey,
        )


def settle(
    session: dict[str, Any],
    item: dict[str, Any],
    status: str,
    code: int | None,
    config: dict[str, Any] | None = None,
    *,
    event_key: str = "",
    source: str = "",
) -> None:
    """把单条已从 transcript.jsonl 确认的调用结果写回检查项，遵守新证据优先规则（不跨版本伪造通过）。"""
    if config is not None:
        sync_requirements(session, config)
    item_step = item.get("step") if type(item.get("step")) is int else None
    item_anon = not bool(str(item.get("callId") or "").strip())
    item_key = item["key"]
    item_sem = str(item.get("semKey") or "")
    if not item_sem:
        prev_ck = (session.get("checks") or {}).get(item_key)
        if isinstance(prev_ck, dict) and isinstance(prev_ck.get("semKey"), str):
            item_sem = prev_ck["semKey"]
    if not item_sem:
        sc = session.get("scopeConfig") if isinstance(session.get("scopeConfig"), dict) else {}
        rsm = sc.get("requiredSemKeys") if isinstance(sc.get("requiredSemKeys"), dict) else {}
        if isinstance(rsm.get(item_key), str):
            item_sem = rsm[item_key]
    item_scope = sanitize_check_scope(item.get("checkScope"))
    if not item_scope:
        prev_ck_sc = (session.get("checks") or {}).get(item_key)
        if isinstance(prev_ck_sc, dict):
            item_scope = sanitize_check_scope(prev_ck_sc.get("checkScope"))
    raw_mscopes = item.get("memberScopes")
    item_mscopes: dict[str, dict[str, Any]] = {}
    if isinstance(raw_mscopes, dict):
        for mk, mv in list(raw_mscopes.items())[:32]:
            if isinstance(mk, str) and mk:
                cm = sanitize_check_scope(mv)
                if cm:
                    item_mscopes[mk[:64]] = cm
    _apply_result(
        session,
        key=item_key,
        label=item.get("label") or "",
        revision=item["revision"],
        seq=item["seq"],
        sub=int(item.get("sub") or 0),
        status=status,
        code=code,
        members=item.get("members") or (),
        event_key=event_key or str(item.get("eventKey") or ""),
        result_step=item_step,
        anon=item_anon,
        source=source,
        tree=item.get("startTree") if status == "passed" else None,
        sem_key=item_sem,
        check_scope=item_scope,
        member_scopes=item_mscopes,
    )
    _sync_verdict(session)


def apply_settled_failure(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    sub: int = 0,
    code: int | None,
    member_keys: list[str] | tuple[str, ...] = (),
    replace_pass: bool = False,
    event_key: str = "",
    result_step: int | None = None,
    config: dict[str, Any] | None = None,
    anon: bool = False,
) -> None:
    """按已脱敏检查键写入或改判失败结果；改判既有通过时同步更新账本并重算组合键与所有成员键。"""
    if config is not None:
        sync_requirements(session, config)
    if not key:
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    target_ord = (seq, eff_sub)
    if replace_pass:
        log = _evidence_log(session)
        had_seq = any(isinstance(rec, dict) and rec_seq_key(rec) == target_ord for rec in log)
        tainted = _taint_floor(session, [key, *member_keys], revision, seq, eff_sub)
        _record_evidence(
            session,
            key=key,
            label=command_label(label),
            revision=revision,
            seq=seq,
            sub=eff_sub,
            status="failed",
            code=code,
            members=(),
            cancelled=False,
            event_key=event_key,
            result_step=result_step,
            anon=anon,
        )
        _recompute_keys(
            session,
            [key, *member_keys],
            revoked_rev=revision,
            revoked_seq=seq,
            revoked_sub=eff_sub,
            ledger_complete=(had_seq or tainted) and _history_intact(session),
            fallback_labels={key: label} if label else None,
            revoked_ekey=event_key,
        )
    else:
        _apply_result(
            session,
            key=key,
            label=command_label(label),
            revision=revision,
            seq=seq,
            sub=eff_sub,
            status="failed",
            code=code,
            members=(),
            event_key=event_key,
            result_step=result_step,
            anon=anon,
        )
    _sync_verdict(session)


def revoke_pass(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    revision: int,
    seq: int,
    sub: int = 0,
    label: str = "",
    event_key: str = "",
    config: dict[str, Any] | None = None,
    ambiguous: bool = False,
) -> None:
    """撤销指定 (revision, seq, sub) 曾认证的通过结果：在账本中标记取消并按全序重算组合键与所有成员键。"""
    if config is not None:
        sync_requirements(session, config)
    if not check_key:
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    target_ord = (seq, eff_sub)
    log = _evidence_log(session)
    found = False
    for rec in log:
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            rec["cancelled"] = True
            if event_key and not rec.get("ekey"):
                rec["ekey"] = str(event_key)[:64]
            found = True
            break
    # 该调用若已被淘汰为账本外水位（或为迁移种子），同步降级为 unknown，避免撤销后仍按水位恢复通过
    tainted = _taint_floor(session, [check_key, *member_keys], revision, seq, eff_sub)
    _recompute_keys(
        session,
        [check_key, *member_keys],
        revoked_rev=revision,
        revoked_seq=seq,
        revoked_sub=eff_sub,
        ledger_complete=(not ambiguous) and (found or tainted) and _history_intact(session),
        fallback_labels={check_key: label} if label else None,
        revoked_key=check_key if member_keys else "",
        revoked_ekey=event_key,
    )
    if ambiguous:
        # 旧会话存在多条不可区分的同名通过候选：仅将受影响目标保守置为待复验，绝不凭先后猜选导致误绿
        checks = session["checks"]
        cur = checks.get(check_key)
        if isinstance(cur, dict) and cur.get("status") == "passed" and rec_seq_key(cur) <= target_ord:
            cur.update(exitCode=None, status="unknown", seq=0, hardBlock=True)
            cur.pop("sub", None)
        if type(revision) is int and revision >= 0 and type(seq) is int and seq > 0:
            # 同步写入未知水位下界，确保后续重跑取消或重算绝不倒退恢复更早的歧义通过
            _floor_merge(session, check_key, {
                "rev": revision, "seq": seq, "sub": eff_sub, "kind": "unknown",
                "code": None, "label": (cur.get("name") if isinstance(cur, dict) else "") or label,
            })
    _sync_verdict(session)


def cancel_pending_call(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    revision: int,
    seq: int,
    sub: int = 0,
    config: dict[str, Any] | None = None,
) -> None:
    """在途 RUNNING/unknown 调用被取消或未执行时，清理其遗留的 unknown 占位并基于证据账本重算受影响检查项。"""
    if config is not None:
        sync_requirements(session, config)
    if not check_key or type(seq) is not int or seq <= 0:
        return
    _recompute_keys(
        session,
        [check_key, *member_keys],
        revoked_rev=revision,
        revoked_seq=seq,
        revoked_sub=sub if (type(sub) is int and sub > 0) else 0,
        ledger_complete=_history_intact(session),
    )
    _sync_verdict(session)


def rebind_pending_revision(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    old_rev: int,
    old_seq: int,
    old_sub: int = 0,
    new_rev: int,
    new_seq: int | None = None,
    new_sub: int | None = None,
    event_key: str = "",
    call_id: str = "",
    config: dict[str, Any] | None = None,
) -> None:
    """将无步号暂估版本的在途/待对账调用向下改绑至真实旧版本，并基于证据账本恢复原版本有效检查状态。"""
    if config is not None:
        sync_requirements(session, config)
    eff_seq = new_seq if (type(new_seq) is int and new_seq > 0) else old_seq
    eff_sub = new_sub if (type(new_sub) is int and new_sub >= 0) else old_sub
    queue = _queue(session)
    for it in queue:
        if not isinstance(it, dict):
            continue
        if (event_key and str(it.get("eventKey") or "") == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            it["revision"] = new_rev
            it["seq"] = eff_seq
            _set_sub(it, eff_sub)
    queue.sort(key=rec_seq_key)
    if check_key and type(old_seq) is int and old_seq > 0:
        _recompute_keys(
            session,
            [check_key, *member_keys],
            revoked_rev=old_rev,
            revoked_seq=old_seq,
            revoked_sub=old_sub if (type(old_sub) is int and old_sub > 0) else 0,
            ledger_complete=_history_intact(session),
        )
    _sync_verdict(session)


def _history_intact(session: dict[str, Any]) -> bool:
    """账本与账本外水位共同覆盖全部历史时为真；水位表溢出或旧会话无法证明完整时为假。"""
    return not session.get("evidenceTruncated")
