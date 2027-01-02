"""AGY Pilot 安全护栏判定器：隐私防泄密、外传命令、高危命令、Plan 锁与测试识别。"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import shlex
from pathlib import Path
from typing import Any

# 宽泛关键词黑名单不误杀的常规源码/文档扩展名（与路径脱敏共用同一份定义）
from core.redaction import _BACKUP_SUFFIX, CODE_AND_DOC_EXTENSIONS, ENV_TEMPLATES
from hooks.config import DEFAULT_SENSITIVE_PATTERNS

FILE_READ_TOOLS: frozenset[str] = frozenset({"read_file"})
FILE_WRITE_TOOLS: frozenset[str] = frozenset({"edit_file", "write_file"})
SUBAGENT_DEFINE_TOOLS: frozenset[str] = frozenset({"define_subagent"})
SUBAGENT_DISPATCH_TOOLS: frozenset[str] = frozenset({"invoke_subagent", "run_workflow"})
SWARM_DISPATCH_ACTIONS: frozenset[str] = frozenset({"add"})
SWARM_DESTRUCTIVE_ACTIONS: frozenset[str] = frozenset({"kill"})


def swarm_action(args: dict[str, Any] | None) -> str:
    """提取 swarm 工具的规范化动作名（兼容 action / Action 及引号包裹）。"""
    if not isinstance(args, dict):
        return ""
    raw = args.get("action")
    if raw is None:
        raw = args.get("Action")
    return str(raw or "").strip().strip('"').lower()


def is_swarm_dispatch(args: dict[str, Any] | None) -> bool:
    return swarm_action(args) in SWARM_DISPATCH_ACTIONS


def is_swarm_destructive(args: dict[str, Any] | None) -> bool:
    return swarm_action(args) in SWARM_DESTRUCTIVE_ACTIONS


def is_define_subagent_writable(args: dict[str, Any] | None) -> bool:
    """判断 define_subagent 参数是否显式请求了写工具权限（兼容 PascalCase / camelCase / snake_case）。"""
    if not isinstance(args, dict):
        return False
    for key in ("EnableWriteTools", "enableWriteTools", "enable_write_tools"):
        raw = args.get(key)
        if raw is True:
            return True
        if isinstance(raw, str) and raw.strip().lower() in ("true", "1", "yes"):
            return True
    return False

# 文档或纯说明文件扩展名（不触发源码交付测试门禁）
NON_SOURCE_EXTENSIONS: frozenset[str] = frozenset({
    ".md", ".mdx", ".txt", ".rst", ".adoc", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".webp"
})

NON_SOURCE_BASENAMES: frozenset[str] = frozenset({
    "readme", "readme.md", "license", "license.md", "changelog", "changelog.md", ".gitignore",
    ".gitattributes"
})

# 常见测试、类型检查与质量验证命令特征（锚定到子命令起始位置；纯构建命令会写产物且不证明行为正确，不计入测试通过）
TEST_COMMAND_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^pytest(?:\s|$)", re.IGNORECASE),
    re.compile(r"^python3?\s+-m\s+(?:unittest|pytest)\b", re.IGNORECASE),
    re.compile(r"^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|typecheck|lint|check)\b", re.IGNORECASE),
    re.compile(r"^(?:npx\s+)?(?:vitest|jest|mocha|ava)\b", re.IGNORECASE),
    re.compile(r"^go\s+test\b", re.IGNORECASE),
    re.compile(r"^cargo\s+(?:test|check|clippy)\b", re.IGNORECASE),
    re.compile(r"^(?:mvn|gradle|\./gradlew)\s+test\b", re.IGNORECASE),
    re.compile(r"^(?:npx\s+)?tsc(?:\s|$)", re.IGNORECASE),
    re.compile(r"^(?:mypy|pyright|ruff\s+check|flake8|eslint)\b", re.IGNORECASE),
    re.compile(r"^agy\s+plugin\s+validate\b", re.IGNORECASE),
]

READONLY_COMMAND_RE = re.compile(
    r"^(?:ls|pwd|cd|cat|head|tail|rg|grep|find|wc|stat|which|echo|uname|ps|id|whoami|date|dirname|basename"
    r"|git\s+(?:status|diff|log|show|branch|rev-parse|describe)"
    r"|python3?\s+--version|node\s+(?:-v|--version)|agy\s+(?:--version|version))(?:\s|$)",
    re.IGNORECASE,
)

LOCALHOST_URL_RE = re.compile(
    r"""https?://(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(:\d+)?(/|\b)""",
    re.IGNORECASE,
)
REMOTE_URL_RE = re.compile(r"""https?://(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)""", re.IGNORECASE)

DANGEROUS_COMMAND_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "检测到破坏性递归删除根/主目录/通配符命令",
        re.compile(
            r"""(^|[;&|]\s*)rm\s+[^\n;|&]*(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)[^\n;|&]*(\s+(/|/\*|~|~/\*|\$HOME|\*|\.)(\s|$|[;&|]))""",
            re.IGNORECASE,
        ),
    ),
    (
        "检测到 git 强制推送（可能覆盖远端提交历史）",
        re.compile(r"""\bgit\s+push\b[^\n;|&]*(\s--force(?:-with-lease)?(\s|$)|\s-f(\s|$))""", re.IGNORECASE),
    ),
    (
        "检测到 git reset --hard（可能丢失未提交修改）",
        re.compile(r"""\bgit\s+reset\s+--hard\b""", re.IGNORECASE),
    ),
    (
        "检测到 git clean -fdx（可能永久删除未跟踪文件与配置）",
        re.compile(r"""\bgit\s+clean\b[^\n;|&]*-[a-zA-Z]*f[a-zA-Z]*d""", re.IGNORECASE),
    ),
    (
        "检测到递归放开全权限 chmod -R 777",
        re.compile(r"""\bchmod\s+-R\s+777\b""", re.IGNORECASE),
    ),
    (
        "检测到磁盘格式化或底层覆写命令 (mkfs / dd)",
        re.compile(r"""(^|[;&|]\s*)(mkfs\.[a-z0-9]+|dd\s+if=)""", re.IGNORECASE),
    ),
]


def normalize_tool_name(name: str | None) -> str:
    """规范化工具名称为小写。"""
    raw = str(name or "").strip().lower()
    if raw.startswith("cortex_step_type_"):
        raw = raw[len("cortex_step_type_") :]
    return raw


def extract_command_line(args: dict[str, Any] | None) -> str:
    """从工具参数中提取终端命令行字符串。"""
    if not isinstance(args, dict):
        return ""
    for key in ("CommandLine", "commandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def extract_file_paths(args: dict[str, Any] | None) -> list[str]:
    """从工具参数中提取所有涉及的文件路径。"""
    if not isinstance(args, dict):
        return []
    found: list[str] = []
    for key in ("Path", "path", "TargetFile", "targetFile", "AbsolutePath", "file_path", "filePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            found.append(val.strip())
    for list_key in ("files", "paths", "Files", "Paths", "edits", "Edits"):
        arr = args.get(list_key)
        if isinstance(arr, list):
            for item in arr:
                if isinstance(item, str) and item.strip():
                    found.append(item.strip())
                elif isinstance(item, dict):
                    found.extend(extract_file_paths(item))
    return found


_PERCENT_ESCAPE_SEQ_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")


def _decode_percent_escapes(raw: str) -> str:
    """纯离线解码路径中的百分号编码（如 %2F/%2E），遇非法 UTF-8 序列保留原样。"""

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        try:
            return bytes.fromhex(token.replace("%", "")).decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            return token

    return _PERCENT_ESCAPE_SEQ_RE.sub(_replace, raw)


def _expand_norm(path_str: str) -> str:
    """剥离 file:// URI、解码 %XX 转义、规范化为正斜杠、展开家目录并折叠 ./ 与 ../。"""
    cleaned = path_str.strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        uri_match = re.match(r"^file://(?:localhost)?(/.*)$", cleaned, re.IGNORECASE)
        if uri_match:
            cleaned = uri_match.group(1)
            if re.match(r"^/[a-zA-Z]:[/\\]", cleaned):
                cleaned = cleaned[1:]
    if "%" in cleaned:
        cleaned = _decode_percent_escapes(cleaned)
    cleaned = cleaned.replace("\\", "/")
    if not cleaned:
        return ""
    if cleaned.startswith("~/") or cleaned == "~":
        try:
            cleaned = str(Path(cleaned).expanduser()).replace("\\", "/")
        except RuntimeError:
            # Windows 缺失 HOME/USERPROFILE/HOMEDRIVE+HOMEPATH 时无法解析家目录，保留 ~/ 字面量降级匹配尾段
            pass
    had_trailing = cleaned.endswith("/") and cleaned != "/"
    normed = posixpath.normpath(cleaned)
    if normed.startswith("//"):
        normed = re.sub(r"^/+", "/", normed)
    if had_trailing and normed != "/" and not normed.endswith("/"):
        normed += "/"
    return normed


# 标准 gitdir 内非容器子目录（多级 submodule 扫描遇此边界即停，避免把分支/对象名误判为配置文件）
_GIT_NON_CONTAINER_DIRS: frozenset[str] = frozenset({
    "refs", "objects", "logs", "branches", "rr-cache", "sequencer", "rebase-merge", "rebase-apply",
})


def _classify_git_tail(tail: list[str]) -> str:
    """将单个 `.git` 目录后的相对路径分段归类为 protected / local_ignore / other。"""
    cur = tail
    while cur:
        if cur in (["config"], ["config.worktree"]) or cur[0] == "hooks":
            return "protected"
        if cur in (["info", "exclude"], ["info", "attributes"]):
            return "local_ignore"
        if cur[0] == "worktrees":
            if len(cur) < 3:
                return "other"
            cur = cur[2:]
            continue
        if cur[0] == "modules":
            if len(cur) < 3:
                return "other"
            # 支持多级路径 submodule（如 modules/vendor/lib/...）及与 worktrees 嵌套组合，至少消费 1 段模块名
            rest = cur[2:]
            advanced = False
            for idx in range(len(rest)):
                sub = rest[idx:]
                head = sub[0]
                if head in _GIT_NON_CONTAINER_DIRS:
                    return "other"
                if sub in (["config"], ["config.worktree"]) or head == "hooks":
                    return "protected"
                if sub in (["info", "exclude"], ["info", "attributes"]):
                    return "local_ignore"
                if head in ("modules", "worktrees"):
                    cur = sub
                    advanced = True
                    break
            if advanced:
                continue
            return "other"
        return "other"
    return "other"


def _classify_git_path(norm_lower: str) -> str | None:
    """判定规范化路径是否指向裸 `.git` 指针文件或位于 `.git/` 目录内部，返回 protected / local_ignore / other；否则返回 None。"""
    cleaned = re.sub(r"^[a-z]:(?!/)", "", norm_lower.rstrip("/"))
    parts = [p for p in cleaned.split("/") if p]
    if not parts:
        return None
    git_indices = [i for i, seg in enumerate(parts) if seg == ".git"]
    if not git_indices:
        return None
    # 末尾为 `.git`（如 submodule / linked worktree 根 `.git` 指针文件，可重定向 gitdir/config/hooks）直接受保护
    if parts[-1] == ".git":
        return "protected"
    kinds = [_classify_git_tail(parts[idx + 1 :]) for idx in git_indices]
    # Fail-closed：任一 `.git` 层级命中受保护配置/钩子即判定受保护，防止嵌套 `.git` 绕过
    if "protected" in kinds:
        return "protected"
    # 仅单一 `.git` 层级且直接指向本地忽略/属性文件时才豁免，防止经由 modules/worktrees 嵌套 `.git` 透穿
    if len(git_indices) == 1 and kinds[0] == "local_ignore":
        return "local_ignore"
    return "other"


def is_protected_guard_config_path(path_str: str) -> bool:
    """判断目标路径是否属于护栏、插件、MCP 或 Git 关键配置/钩子文件（防止静默自篡改）。"""
    if not path_str or not path_str.strip():
        return False
    norm = _expand_norm(path_str).rstrip("/").lower()
    base = os.path.basename(norm)
    if base in ("hooks.json", "mcp_config.json"):
        return True
    if norm == ".agents/agy-pilot.json" or norm.endswith("/.agents/agy-pilot.json"):
        return True
    if norm.endswith("/agy-pilot/config.json"):
        return True
    return _classify_git_path(norm) == "protected"


def _is_broad_keyword_pattern(pat: str) -> bool:
    """判定是否为类似 *secret* / *credentials* 的宽泛关键词通配模式。"""
    pat_s = pat.strip()
    return len(pat_s) > 2 and pat_s.startswith("*") and pat_s.endswith("*") and "/" not in pat_s and "." not in pat_s


_ABS_PAT_RE = re.compile(r"^(?:[A-Za-z]:)?/")
_EXPANDED_PATTERN_CACHE: dict[tuple[str, str | None, str | None, str | None, str | None], str] = {}
_EXPANDED_PATTERN_CACHE_MAX = 256


def _expand_pattern_cached(pat: str) -> str:
    """按当前家目录环境变量组合键缓存敏感模式路径展开，避免热点重复 expanduser 与 normpath。"""
    if pat.startswith("~/"):
        env = os.environ
        key = (
            pat,
            env.get("HOME"),
            env.get("USERPROFILE"),
            env.get("HOMEDRIVE"),
            env.get("HOMEPATH"),
        )
    else:
        key = (pat, None, None, None, None)
    cached = _EXPANDED_PATTERN_CACHE.get(key)
    if cached is not None:
        return cached
    expanded = _expand_norm(pat)
    if len(_EXPANDED_PATTERN_CACHE) >= _EXPANDED_PATTERN_CACHE_MAX:
        _EXPANDED_PATTERN_CACHE.clear()
    _EXPANDED_PATTERN_CACHE[key] = expanded
    return expanded


def _match_pattern(path_norm: str, basename: str, pattern: str) -> bool:
    """判断规范化路径是否命中单一模式（支持 ~/ 前缀、绝对路径、目录片段与通配符）。"""
    pat = pattern.strip().replace("\\", "/")
    if not pat:
        return False

    if pat.startswith("~/"):
        expanded_pat = _expand_pattern_cached(pat)
        if expanded_pat.endswith("/"):
            if (path_norm + "/").startswith(expanded_pat) or f"/{pat[2:]}" in f"{path_norm}/":
                return True
        else:
            if path_norm.rstrip("/") == expanded_pat or path_norm.startswith(expanded_pat + "/"):
                return True
            if path_norm.rstrip("/").endswith("/" + pat[2:]):
                return True
        return False

    # 工作区会将白名单展开为绝对路径，Windows 盘符路径也必须按完整路径匹配。
    if "/" in pat and "*" not in pat and "?" not in pat and _ABS_PAT_RE.match(pat):
        expanded_pat = _expand_pattern_cached(pat)
        if expanded_pat.endswith("/"):
            return (path_norm + "/").lower().startswith(expanded_pat.lower())
        return path_norm.rstrip("/").lower() == expanded_pat.rstrip("/").lower()

    if pat.endswith("/"):
        seg = pat.rstrip("/")
        return f"/{seg}/" in f"{path_norm}/" or path_norm.startswith(pat)

    if "*" in pat or "?" in pat:
        return fnmatch.fnmatch(basename.lower(), pat.lower()) or fnmatch.fnmatch(
            path_norm.lower(), pat.lower()
        )

    return basename.lower() == pat.lower() or path_norm.rstrip("/").lower().endswith("/" + pat.lower())


_ENV_GLOB_TOKEN_RE = re.compile(r"^\.env[*?\[]", re.IGNORECASE)
_SHELL_PUNCT_TOKENS: frozenset[str] = frozenset({";", "|", "||", "&", "&&", "<", ">", ">>", "(", ")"})


def is_sensitive_path(
    path_str: str,
    config: dict[str, Any],
    *,
    is_command_token: bool = False,
) -> bool:
    """判断给定路径是否属于应受保护的敏感凭据文件（含 .bak/.backup/.old/~ 等凭据备份变体）。"""
    if not path_str or not path_str.strip():
        return False
    path_norm = _expand_norm(path_str)
    trimmed_norm = path_norm.rstrip("/")
    basename = os.path.basename(trimmed_norm)
    base_no_bak = re.sub(_BACKUP_SUFFIX, "", basename, flags=re.IGNORECASE)
    if basename.lower() in ENV_TEMPLATES or (base_no_bak and base_no_bak.lower() in ENV_TEMPLATES):
        return False

    for allow_pat in config.get("sensitivePathAllowlist", []):
        if _match_pattern(path_norm, basename, str(allow_pat)):
            return False

    check_base = base_no_bak if base_no_bak else basename
    _, ext = os.path.splitext(check_base.lower())
    path_no_bak = (
        trimmed_norm[: len(trimmed_norm) - len(basename)] + base_no_bak
        if (base_no_bak and base_no_bak != basename)
        else ""
    )
    raw_stripped = path_str.strip().replace("\\", "/")
    raw_patterns = (
        config["sensitivePathPatterns"]
        if (isinstance(config, dict) and "sensitivePathPatterns" in config)
        else DEFAULT_SENSITIVE_PATTERNS
    )
    patterns = [str(p) for p in (raw_patterns or [])]

    # 拦截命令中形如 `cat .env*` 的敏感点文件通配读取
    if is_command_token and _ENV_GLOB_TOKEN_RE.match(check_base):
        if any(p.strip().lower() in (".env", ".env.*") for p in patterns):
            return True

    for pat_str in patterns:
        matched = _match_pattern(path_norm, basename, pat_str) or (
            bool(path_no_bak) and _match_pattern(path_no_bak, base_no_bak, pat_str)
        )
        if matched:
            if _is_broad_keyword_pattern(pat_str):
                # 常规代码/文档文件名（如 secret_manager.py 及其备份）不误杀
                if ext in CODE_AND_DOC_EXTENSIONS:
                    continue
                # 终端命令里的纯检索关键词（如 rg "secret" src/、pytest -k secret）不误杀
                if (
                    is_command_token
                    and "/" not in raw_stripped
                    and not raw_stripped.startswith(".")
                    and not ext
                ):
                    continue
            return True
    return False


def is_artifact_only_path(
    path_str: str,
    workspace_paths: list[str] | None,
    artifact_dir: str | None = None,
    cwd: str | None = None,
) -> bool:
    """判断路径是否仅落在当前会话 Artifact 目录内且严格位于所有工作区目录之外（防符号链接穿透工作区）。"""
    if not path_str or not path_str.strip() or not artifact_dir or not artifact_dir.strip():
        return False
    raw = path_str.strip()
    is_explicit_abs = (
        raw.startswith("/")
        or raw.startswith("~")
        or bool(re.match(r"^[a-zA-Z]:[/\\]", raw))
        or raw.startswith("\\\\")
    )
    try:
        if is_explicit_abs:
            target = Path(raw).expanduser().resolve(strict=False)
        else:
            base_dir = (
                cwd.strip()
                if isinstance(cwd, str) and cwd.strip()
                else (
                    str(workspace_paths[0]).strip()
                    if isinstance(workspace_paths, list) and workspace_paths and isinstance(workspace_paths[0], str)
                    else ""
                )
            )
            if not base_dir:
                return False
            target = (Path(base_dir).expanduser() / raw).resolve(strict=False)
        art_root = Path(artifact_dir.strip()).expanduser().resolve(strict=False)
        target.relative_to(art_root)
    except (OSError, RuntimeError, ValueError):
        return False

    ws_candidates: list[str] = []
    if isinstance(workspace_paths, list):
        ws_candidates.extend(w for w in workspace_paths if isinstance(w, str) and w.strip())
    if isinstance(cwd, str) and cwd.strip() and cwd.strip() not in ws_candidates:
        ws_candidates.append(cwd.strip())
    # 缺失工作区与 cwd 基准时按 fail-closed 保守不豁免，防止无法确认路径位于工作区之外
    if not ws_candidates:
        return False
    for ws in ws_candidates:
        try:
            ws_root = Path(ws).expanduser().resolve(strict=False)
            target.relative_to(ws_root)
            return False
        except ValueError:
            continue
        except (OSError, RuntimeError):
            return False
    return True


def is_outside_workspace(
    path_str: str,
    workspace_paths: list[str] | None,
    artifact_dir: str | None = None,
    cwd: str | None = None,
) -> bool:
    """判断绝对路径或含 `..` 穿越的相对路径是否落在当前工作区与安全临时目录之外。"""
    if not workspace_paths or not path_str or not path_str.strip():
        return False
    raw = path_str.strip()
    is_explicit_abs = (
        raw.startswith("/")
        or raw.startswith("~")
        or bool(re.match(r"^[a-zA-Z]:[/\\]", raw))
        or raw.startswith("\\\\")
    )
    has_parent_traversal = ".." in raw.replace("\\", "/").split("/")
    if not is_explicit_abs and not has_parent_traversal:
        return False

    try:
        if is_explicit_abs:
            target = Path(raw).expanduser().resolve(strict=False)
        else:
            base_dir = cwd if isinstance(cwd, str) and cwd.strip() else str(workspace_paths[0])
            target = (Path(base_dir).expanduser() / raw).resolve(strict=False)
    except OSError:
        return False

    allowed_roots: list[str] = []
    for root in list(workspace_paths) + ([artifact_dir] if artifact_dir else []):
        if not isinstance(root, str) or not root.strip():
            continue
        try:
            allowed_roots.append(str(Path(root.strip()).expanduser().resolve(strict=False)))
        except OSError:
            continue

    if not allowed_roots:
        return False

    import tempfile  # noqa: PLC0415  懒加载：tempfile 会连带导入 shutil/random，约 7ms

    for tmp_candidate in ("/tmp", "/private/tmp", tempfile.gettempdir()):
        try:
            allowed_roots.append(str(Path(tmp_candidate).resolve(strict=False)))
        except OSError:
            continue

    target_str = str(target)
    for root_str in allowed_roots:
        try:
            if os.path.commonpath([target_str, root_str]) == root_str:
                return False
        except ValueError:
            continue
    return True


def _extract_candidate_tokens(cmd: str) -> list[str]:
    """提取命令行中可能引用本地敏感文件的候选路径片段（正确切分紧贴的 | / ; / & / < / >）。"""
    try:
        lexer = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        tokens = re.split(r"[\s;|&<>]+", cmd)

    candidates: list[str] = []
    for tok in tokens:
        if not tok or tok in _SHELL_PUNCT_TOKENS:
            continue
        if tok.startswith("-"):
            # 处理 --env-file=.env 或 -d@secret.json 这类参数形式
            if "=" in tok:
                rhs = tok.split("=", 1)[1].strip("'\"@")
                if rhs:
                    candidates.append(rhs)
            elif re.match(r"^-[dFT]@(.+)$", tok):
                candidates.append(tok[3:].strip("'\""))
            continue
        if tok.startswith(("http://", "https://", "ws://", "wss://")):
            continue
        if "=" in tok and not tok.startswith(("/", "~", ".")):
            rhs = tok.split("=", 1)[1].strip("'\"@")
            if rhs:
                candidates.append(rhs)
        cleaned = tok.strip("'\"<>")
        if cleaned.startswith("@") and len(cleaned) > 1:
            candidates.append(cleaned[1:])
        candidates.append(cleaned)

    # 补充抓取内联脚本里的单引号/双引号路径，如 open('.env')
    for quoted in re.findall(r"""["']([^"'\n]{2,120})["']""", cmd):
        if not quoted.startswith(("http://", "https://")):
            candidates.append(quoted.strip())
    return candidates


def check_command_sensitive_read(cmd: str, config: dict[str, Any]) -> str | None:
    """检查终端命令是否直接引用或读取敏感凭据文件。"""
    if not cmd:
        return None
    for tok in _extract_candidate_tokens(cmd):
        if is_sensitive_path(tok, config, is_command_token=True):
            # 返回脱敏提示，避免记录完整路径或内容
            return "终端命令引用了受保护的敏感路径"
    return None


# 整体输出环境变量（可能包含 API Key / Token）的子命令
_ENV_DUMP_SEGMENT_RE = re.compile(
    r"^(?:env|printenv|set|export|export\s+-p|declare\s+-[px]+|typeset\s+-x)\s*$"
    r"|^printenv\s+\S"
    r"|/proc/(?:self|\d+|\$\$)/environ\b",
    re.IGNORECASE,
)
_ENV_DUMP_INLINE_RE = re.compile(
    r"(?:print|pprint|console\.log|json\.dumps|JSON\.stringify)\s*\(\s*(?:dict\s*\(\s*)?"
    r"(?:os\.environ|process\.env)\s*\)"
    r"|\bGet-ChildItem\s+env:",
    re.IGNORECASE,
)


def check_env_dump(cmd: str) -> str | None:
    """检查终端命令是否整体输出进程环境变量（env / printenv / os.environ 等），防止密钥进入模型上下文。"""
    if not cmd:
        return None
    if _ENV_DUMP_INLINE_RE.search(cmd):
        return "终端命令会整体输出环境变量，可能泄露密钥"
    for seg in _split_shell_segments(cmd):
        clean = " ".join(seg.split())
        # 剥离前置变量赋值（如 FOO=1 env），保留 env 自身以便识别裸 env
        clean = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", clean)
        if _ENV_DUMP_SEGMENT_RE.search(clean):
            return "终端命令会整体输出环境变量，可能泄露密钥"
    return None


def _has_only_localhost_urls(cmd: str) -> bool:
    """判断命令中的所有 HTTP URL 是否均为本机回环地址（支持 IPv6 [::1]）。"""
    urls = REMOTE_URL_RE.findall(cmd)
    if not urls:
        return False
    for host in urls:
        host_lower = host.lower()
        if host_lower.startswith("["):
            if host_lower not in ("[::1]", "[0:0:0:0:0:0:0:1]"):
                return False
        else:
            host_name = host_lower.split(":")[0]
            if host_name not in ("localhost", "127.0.0.1", "0.0.0.0"):
                return False
    return True


def _has_remote_scp_target(cmd: str) -> bool:
    """检测 scp/rsync/sftp/ftp 命令中的远程目标（支持 user@host:path 与 SSH 别名 host:path）。"""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    for tok in tokens:
        if not tok or tok.startswith("-"):
            continue
        if re.match(r"^[a-zA-Z]:[/\\]", tok):
            continue
        if re.match(r"^(https?|ftp|sftp|file|ssh)://", tok, re.IGNORECASE):
            continue
        if re.match(r"^[a-zA-Z0-9_.-]+@[a-zA-Z0-9_.-]+:", tok):
            return True
        alias_match = re.match(r"^([a-zA-Z0-9][a-zA-Z0-9.-]*):([^\s]*)$", tok)
        if alias_match:
            host = alias_match.group(1).lower()
            if host not in ("localhost", "127.0.0.1"):
                return True
    return False


def check_outbound_network(cmd: str) -> str | None:
    """检测向非本机外部目标发送/上传数据或远程拉取执行脚本的命令。"""
    if not cmd:
        return None

    # 1. scp / rsync / sftp / ftp 向远程主机传文件（含 SSH 别名）
    if re.search(r"""\b(scp|rsync|sftp|ftp)\b""", cmd):
        if _has_remote_scp_target(cmd):
            return "检测到向远程主机传输数据的 scp/rsync/sftp 命令"

    # 2. 管道直接把数据喂给 curl / wget / nc
    if re.search(r"""\|\s*(curl|wget|nc|ncat|socat)\b""", cmd):
        if not _has_only_localhost_urls(cmd):
            return "检测到通过管道向外部网络发送数据的命令"

    # 3. curl / wget 远程下载直接管道进 shell/解释器执行
    if re.search(r"""\b(curl|wget)\b[^\n]*\|\s*(?:env\s+)?(sh|bash|zsh|dash|ksh|python3?|node)\b""", cmd, re.IGNORECASE):
        if not _has_only_localhost_urls(cmd):
            return "检测到从外部网络拉取并直接执行的 curl/wget 管道命令"

    # 4. curl / wget 带上传/POST、命令替换或疑似外传查询参数，且目标不是 localhost
    if re.search(r"""\b(curl|wget)\b""", cmd):
        has_payload_flag = bool(
            re.search(
                r"""(?:\s-[dFT](?:\b|@|["'{\[]|\w+=)|\s--data(?:-(?:raw|binary|urlencode))?\b|\s--form\b|\s--upload-file\b|\s--post-(?:data|file)\b|\s-X\s*(?:POST|PUT|PATCH)\b)""",
                cmd,
            )
        )
        has_exfil_query = bool(
            re.search(
                r"""(\$\(|`|\?[^\s]*\b(secret|token|key|password|passwd|credential|data|payload)=)""",
                cmd,
                re.IGNORECASE,
            )
        )
        if (has_payload_flag or has_exfil_query) and not _has_only_localhost_urls(cmd):
            return "检测到向外部接口提交/上传数据的 curl/wget 命令"

    # 5. nc / ncat 非监听外连
    if re.search(r"""(^|[;&|]\s*)(nc|ncat)\b""", cmd) and not re.search(r"""\s-l\b""", cmd):
        if not re.search(r"""\b(localhost|127\.0\.0\.1|::1)\b""", cmd):
            return "检测到向外部目标建立原始 Socket 连接的 nc/ncat 命令"

    # 6. 内联脚本外联（python -c / node -e / ruby -e / perl -e）
    if re.search(r"""\b(python3?|node|ruby|perl)\b[^\n;|&]*\s-(c|e)\b""", cmd, re.IGNORECASE):
        if re.search(
            r"""\b(urllib|requests|httpx|aiohttp|http\.client|socket|XMLHttpRequest|WebSocket)\b|\bfetch\s*\(|https?://""",
            cmd,
            re.IGNORECASE,
        ):
            if not _has_only_localhost_urls(cmd):
                return "检测到内联脚本发起外部网络通信"

    return None


def check_dangerous_command(cmd: str) -> str | None:
    """检测高危不可逆破坏性终端命令。"""
    if not cmd:
        return None
    for reason, pattern in DANGEROUS_COMMAND_RULES:
        if pattern.search(cmd):
            return reason
    return None


def is_source_file(path_str: str) -> bool:
    """判断修改路径是否为源码/配置（排除纯文档、图片、说明及本地 Git 忽略/属性文件）。"""
    norm = _expand_norm(path_str)
    lower = norm.lower()
    git_kind = _classify_git_path(lower)
    if git_kind == "local_ignore":
        return False
    if git_kind is not None:
        return True
    basename = os.path.basename(lower)
    if basename in NON_SOURCE_BASENAMES:
        return False
    _, ext = os.path.splitext(lower)
    if ext in NON_SOURCE_EXTENSIONS:
        return False
    if "/docs/" in lower or lower.startswith("docs/"):
        if ext in ("", ".md", ".txt", ".rst"):
            return False
    return True


_RELEASE_INPUT_EXACT_BASENAMES: frozenset[str] = frozenset({
    "license", "license.md", "plugin.json", "hooks.json", "mcp_config.json",
})
_RELEASE_INPUT_REL_PATHS: tuple[str, ...] = (
    ".github/workflows/ci.yml",
    "scripts/install.sh",
    "scripts/install.ps1",
    "scripts/package.py",
    "scripts/package.sh",
    "scripts/verify_package.py",
    "mcp/panel/panel.html",
)


def is_release_input_file(path_str: str) -> str:
    """判定目标路径是否属于发布/打包/CI 输入文件，命中时返回脱敏相对短标签，普通文档返回空串。"""
    if not path_str or not str(path_str).strip():
        return ""
    norm = _expand_norm(path_str).strip("/")
    if not norm:
        return ""
    lower = norm.lower()
    if "/docs/" in f"/{lower}" or lower.startswith("docs/"):
        return ""
    base_raw = os.path.basename(norm)
    base_lower = base_raw.lower()
    if base_lower in _RELEASE_INPUT_EXACT_BASENAMES:
        return base_raw
    for rel in _RELEASE_INPUT_REL_PATHS:
        if lower == rel or lower.endswith("/" + rel):
            return rel
    # ui-src 面板源码影响 mcp/panel/panel.html 重建与发布包一致性
    if lower.startswith("ui-src/") or "/ui-src/" in lower:
        idx = lower.rfind("ui-src/")
        return norm[idx:]
    return ""


def _split_shell_segments(cmd: str, *, reject_redirect: bool = False) -> list[str]:
    """按引号外的命令分隔符（&&, ||, ;, &, |, 换行）切分命令片段；reject_redirect 为真时遇引号外 `>` 返回空列表。"""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and quote != "'":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if quote:
            if ch == quote:
                quote = None
            buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if reject_redirect and ch == ">":
            return []
        if cmd[i : i + 2] in ("&&", "||") or ch in (";", "&", "|", "\n"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 2 if cmd[i : i + 2] in ("&&", "||") else 1
            continue
        buf.append(ch)
        i += 1

    if reject_redirect and (quote or escaped):
        return []
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _strip_env_prefix(segment: str) -> str:
    """剥离单个子命令起始的环境变量赋值及 env/time 修饰符。"""
    cur = segment.strip()
    while cur:
        m = re.match(r"^(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]+)\s+)+", cur)
        if m:
            cur = cur[m.end() :].lstrip()
            continue
        m_mod = re.match(r"^(?:env|time|nice|command)\s+", cur)
        if m_mod:
            cur = cur[m_mod.end() :].lstrip()
            continue
        break
    return cur


_FIND_WRITE_ARGS = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}
_BRANCH_LIST_FLAGS = {"--list", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at"}
_BRANCH_QUERY_FLAGS = {"--all", "--remotes", "--verbose", "--no-color", "--show-current",
                       "--format", "--sort", "--column", "--no-column", "--color", "--abbrev", "--no-abbrev"}
# 这些查询选项始终带一个必需值（未用 = 拼接时消费下一个参数，避免把格式串或排序键误判成新分支名）
_BRANCH_REQUIRED_VALUE_FLAGS = {"--format", "--sort", "--points-at"}


def _branch_query(args: list[str]) -> bool:
    """裸名称会创建分支，仅显式查询形式允许额外的位置参数。"""
    listing = False
    tokens = iter(args)
    for arg in tokens:
        flag = arg.split("=", 1)[0]
        if flag in _BRANCH_LIST_FLAGS or arg == "-l":
            listing = True
            if arg in _BRANCH_REQUIRED_VALUE_FLAGS:
                next(tokens, None)
        elif arg == "--":
            return listing
        elif flag in _BRANCH_QUERY_FLAGS or re.fullmatch(r"-[arv]+", arg):
            if arg in _BRANCH_REQUIRED_VALUE_FLAGS:
                next(tokens, None)
        elif arg.startswith("-") or not listing:
            return False
    return True


def _option_names(args: list[str], value_flags: tuple[str, ...] = ()) -> set[str]:
    """按工具的参数语义区分选项、选项值和 -- 之后的字面量。"""
    options = set()
    tokens = iter(args)
    for arg in tokens:
        if arg == "--":
            break
        if arg in value_flags:
            next(tokens, None)
        elif arg.startswith("-"):
            options.add(arg.split("=", 1)[0])
    return options


def _cd_query(args: list[str]) -> bool:
    """仅允许常规切换目录参数（可选 -L/-P 与 --，后跟至多一个目标路径）。"""
    seen_target = False
    end_options = False
    for arg in args:
        if seen_target:
            return False
        if not end_options and arg == "--":
            end_options = True
            continue
        if not end_options and arg.startswith("-") and arg != "-":
            if not re.fullmatch(r"-[LP]+", arg):
                return False
            continue
        seen_target = True
    return True


def _is_readonly_segment(clean: str) -> bool:
    """判定单个子命令是否为无副作用的只读排查命令（排除 find -delete/-exec、git branch -D 等写入型参数）。"""
    if not READONLY_COMMAND_RE.match(clean):
        return False
    try:
        program, *args = shlex.split(clean)
    except ValueError:
        return False
    program = program.lower()
    if program == "cd":
        return _cd_query(args)
    if program == "git":
        subcommand = args[0].lower()
        if subcommand == "branch":
            return _branch_query(args[1:])
        if subcommand in ("diff", "log", "show"):
            # Git 接受长参数的唯一前缀缩写。
            options = _option_names(args[1:])
            return not any(name.startswith(opt) for opt in options if opt.startswith("--")
                           for name in ("--output", "--ext-diff"))
    if program == "rg":
        return "--pre" not in _option_names(args, ("-e", "--regexp", "-g", "--glob", "-f", "--file"))
    if program == "find":
        return _FIND_WRITE_ARGS.isdisjoint(args)
    if program == "date":
        return not any(arg.startswith("-s") or arg.split("=", 1)[0] == "--set" for arg in args)
    return True


def has_masked_exit_code(cmd: str) -> bool:
    """检测命令末尾或子句是否通过 `|| true` / `|| :` / `; true` 掩盖失败退出码。"""
    if not cmd:
        return False
    return bool(re.search(r"(?:\|\|\s*(?:true|:)|;\s*true)\s*(?:$|;|&|\n)", cmd))


def _write_free_segments(cmd: str) -> list[str]:
    """剥离无害重定向后切分子命令（已去掉前置环境变量）；含命令替换或真实写重定向时返回空列表。"""
    # 命令替换可在只读命令内嵌套任意写操作，直接拒绝
    if not cmd or not cmd.strip() or any(tok in cmd for tok in ("`", "$(", "<(", ">(")):
        return []
    stripped = _HARMLESS_REDIRECT_RE.sub(" ", cmd)
    return [_strip_env_prefix(seg) for seg in _split_shell_segments(stripped, reject_redirect=True)]


def is_readonly_shell_command(cmd: str) -> bool:
    """判断终端命令是否全部由只读排查命令组成（允许 2>&1 与 >/dev/null 无害重定向，排除写入型参数）。"""
    segments = _write_free_segments(cmd)
    return bool(segments) and all(seg and _is_readonly_segment(seg) for seg in segments)


def _trusted_check(command: str, config: dict[str, Any]) -> bool:
    """仅用户设置的命令可以带附加参数。保留引号内空白和 Windows 路径原文。"""
    trusted = config.get("_trustedTestCmd", config.get("deliveryTestCmd")) or ""
    return bool(trusted and (command == trusted or command.startswith(trusted + " ")))


def _check_writes(command: str) -> bool:
    # npm 的 -- 会把随后的选项转发给检查工具，仍需检查自动修复参数。
    try:
        return any(arg.split("=", 1)[0] in ("--fix", "--fix-only", "--write", "--output-file")
                   or arg.endswith(":fix") for arg in shlex.split(command))
    except ValueError:
        return True


def _lock_unsafe_check(command: str) -> bool:
    """识别会写快照或输出编译产物的检查命令：仍可作验收项，但不得在只读/计划/熔断锁内放行。"""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return True
    if not tokens:
        return False
    idx = 0
    if tokens[0].lower() == "npx":
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-"):
            idx += 1
    if idx >= len(tokens):
        return False
    tool = tokens[idx].lower()
    args = tokens[idx + 1 :]
    if tool == "jest":
        return any(a == "-u" or a.split("=", 1)[0].lower() in ("--updatesnapshot", "--update-snapshot") for a in args)
    if tool == "vitest":
        return any(
            a == "-u" or a.split("=", 1)[0].lower() in ("--update", "--updatesnapshot", "--update-snapshot")
            for a in args
        )
    if tool == "tsc":
        # 不带 --noEmit 的 tsc 会输出编译产物；--noEmit=false 同样会写盘
        return not any(a.lower() in ("--noemit", "--noemit=true") for a in args)
    return False


def _builtin_check(command: str) -> bool:
    return any(pat.match(command) for pat in TEST_COMMAND_PATTERNS)


def is_test_or_verify_command(cmd: str, config: dict[str, Any]) -> bool:
    """判断终端命令是否属于测试、构建或静态检查验证命令（仅在子命令起始位置匹配）。"""
    stripped = cmd.strip() if cmd else ""
    if not stripped:
        return False
    if stripped == config.get("deliveryTestCmd"):
        return True
    for seg in _split_shell_segments(cmd):
        clean = _strip_env_prefix(seg)
        if (_builtin_check(clean) or _trusted_check(clean, config)) and not _check_writes(clean):
            return True
    return False


# 锁内放行时允许剥离的无害重定向（2>&1、>/dev/null、&>/dev/null，严格限定边界防 >/dev/null.evil 绕过）
_HARMLESS_REDIRECT_RE = re.compile(
    r"(?<!>)(?:&>\s*/dev/null|\d*>&\d+|\d*>\s*/dev/null)(?=$|\s|[;|&)])"
)


def is_lock_safe_command(cmd: str, config: dict[str, Any]) -> bool:
    """判定只读覆写/熔断锁/Plan 锁生效时可放行的终端命令：每个子命令均须为只读排查或测试验证命令。"""
    segments = _write_free_segments(cmd)
    for seg in segments:
        if READONLY_COMMAND_RE.match(seg):
            if not _is_readonly_segment(seg):
                return False
        elif not (_builtin_check(seg) or _trusted_check(seg, config)) or _check_writes(seg) or _lock_unsafe_check(seg):
            return False
    return bool(segments)
