"""AGY Pilot 安全护栏判定器：隐私防泄密、外传命令、高危命令、Plan 锁与测试识别。"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import shlex
import tempfile
from pathlib import Path
from typing import Any

FILE_READ_TOOLS: frozenset[str] = frozenset({"read_file", "view_file"})
FILE_SEARCH_TOOLS: frozenset[str] = frozenset({"grep_search", "find_by_name"})
FILE_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "apply_edits",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
SUBAGENT_DISPATCH_TOOLS: frozenset[str] = frozenset({"invoke_subagent", "run_workflow"})

# 宽泛关键词黑名单不误杀的常规源码/文档扩展名
CODE_AND_DOC_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".md",
        ".rst",
        ".html",
        ".css",
        ".scss",
        ".vue",
        ".svelte",
    }
)

# 明确放行的示例环境变量文件（不包含真实密钥）
SAFE_ENV_BASENAMES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        ".env.schema",
        "env.example",
    }
)

# 文档或纯说明文件扩展名（不触发源码交付测试门禁）
NON_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".md",
        ".mdx",
        ".txt",
        ".rst",
        ".adoc",
        ".png",
        ".jpg",
        ".jpeg",
        ".svg",
        ".gif",
        ".webp",
    }
)

NON_SOURCE_BASENAMES: frozenset[str] = frozenset(
    {
        "readme",
        "readme.md",
        "license",
        "license.md",
        "changelog",
        "changelog.md",
        ".gitignore",
        ".gitattributes",
    }
)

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
    r"^(?:ls|pwd|cat|head|tail|rg|grep|find|wc|stat|which|echo|uname|ps|id|whoami|date|pwd|dirname|basename"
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


def extract_search_targets(args: dict[str, Any] | None) -> list[str]:
    """从检索类工具参数中提取目录与文件过滤模式（忽略纯文本 Query）。"""
    if not isinstance(args, dict):
        return []
    found: list[str] = []
    for key in ("SearchPath", "searchPath", "SearchDirectory", "searchDirectory", "Pattern", "pattern"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            found.append(val.strip())
    for list_key in ("Includes", "includes"):
        arr = args.get(list_key)
        if isinstance(arr, list):
            for item in arr:
                if isinstance(item, str) and item.strip():
                    found.append(item.strip())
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
    uri_match = re.match(r"^file://(?:localhost)?(/.*)$", cleaned, re.IGNORECASE)
    if uri_match:
        cleaned = uri_match.group(1)
        if re.match(r"^/[a-zA-Z]:[/\\]", cleaned):
            cleaned = cleaned[1:]
    cleaned = _decode_percent_escapes(cleaned).replace("\\", "/")
    if not cleaned:
        return ""
    if cleaned.startswith("~/") or cleaned == "~":
        cleaned = str(Path(cleaned).expanduser()).replace("\\", "/")
    had_trailing = cleaned.endswith("/") and cleaned != "/"
    normed = posixpath.normpath(cleaned)
    if normed.startswith("//"):
        normed = re.sub(r"^/+", "/", normed)
    if had_trailing and normed != "/" and not normed.endswith("/"):
        normed += "/"
    return normed


def is_protected_guard_config_path(path_str: str) -> bool:
    """判断目标路径是否属于护栏、插件或 MCP 关键配置文件（防止静默自篡改）。"""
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
    return False


def _is_broad_keyword_pattern(pat: str) -> bool:
    """判定是否为类似 *secret* / *credentials* 的宽泛关键词通配模式。"""
    pat_s = pat.strip()
    return len(pat_s) > 2 and pat_s.startswith("*") and pat_s.endswith("*") and "/" not in pat_s and "." not in pat_s


def _match_pattern(path_norm: str, basename: str, pattern: str) -> bool:
    """判断规范化路径是否命中单一模式（支持 ~/ 前缀、绝对路径、目录片段与通配符）。"""
    pat = pattern.strip().replace("\\", "/")
    if not pat:
        return False

    if pat.startswith("~/"):
        expanded_pat = _expand_norm(pat)
        if expanded_pat.endswith("/"):
            if (path_norm + "/").startswith(expanded_pat) or f"/{pat[2:]}" in f"{path_norm}/":
                return True
        else:
            if path_norm.rstrip("/") == expanded_pat or path_norm.startswith(expanded_pat + "/"):
                return True
            if path_norm.rstrip("/").endswith("/" + pat[2:]):
                return True
        return False

    if pat.startswith("/") and "*" not in pat and "?" not in pat:
        expanded_pat = _expand_norm(pat)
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
    """判断给定路径是否属于应受保护的敏感凭据文件。"""
    if not path_str or not path_str.strip():
        return False
    path_norm = _expand_norm(path_str)
    basename = os.path.basename(path_norm.rstrip("/"))
    if basename.lower() in SAFE_ENV_BASENAMES:
        return False

    for allow_pat in config.get("sensitivePathAllowlist", []):
        if _match_pattern(path_norm, basename, str(allow_pat)):
            return False

    _, ext = os.path.splitext(basename.lower())
    raw_stripped = path_str.strip().replace("\\", "/")
    patterns = [str(p) for p in config.get("sensitivePathPatterns", [])]

    # 拦截命令中形如 `cat .env*` 的敏感点文件通配读取
    if is_command_token and _ENV_GLOB_TOKEN_RE.match(basename):
        if any(p.strip().lower() in (".env", ".env.*") for p in patterns):
            return True

    for pat_str in patterns:
        if _match_pattern(path_norm, basename, pat_str):
            if _is_broad_keyword_pattern(pat_str):
                # 常规代码/文档文件名（如 secret_manager.py）不误杀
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
            safe_name = os.path.basename(tok.rstrip("/\\")) or "sensitive-file"
            return f"终端命令引用了受保护的敏感路径 ({safe_name})"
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
    """判断修改路径是否为源码/配置（排除纯文档、图片、说明文件）。"""
    norm = _expand_norm(path_str)
    lower = norm.lower()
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


def _split_shell_segments(cmd: str) -> list[str]:
    """按引号外的命令分隔符（&&, ||, ;, &, |, 换行）切分命令片段。"""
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
        if cmd[i : i + 2] in ("&&", "||"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 2
            continue
        if ch in (";", "&", "|", "\n"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _strip_env_prefix(segment: str) -> str:
    """剥离单个子命令起始的环境变量赋值及 env/time 修饰符。"""
    cur = " ".join(segment.split())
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


def _has_unquoted_redirect(cmd: str) -> bool:
    """判断命令是否在引号外包含重定向写符号（> 或 >>）。"""
    quote: str | None = None
    escaped = False
    for ch in cmd:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ">":
            return True
    return False


# 只读命令中仍可能产生写入/删除副作用的参数
_FIND_WRITE_ARGS_RE = re.compile(r"(?:^|\s)-(?:delete|exec|execdir|ok|okdir|fprint0?|fprintf|fls)\b")
_GIT_BRANCH_WRITE_ARGS_RE = re.compile(r"(?:^|\s)(?:-[dDmMcC]\b|--delete\b|--move\b|--copy\b|--force\b)")


def _is_readonly_segment(clean: str) -> bool:
    """判定单个子命令是否为无副作用的只读排查命令（排除 find -delete/-exec、git branch -D 等写入型参数）。"""
    if not READONLY_COMMAND_RE.match(clean):
        return False
    lower = clean.lower()
    if re.match(r"^find\b", lower) and _FIND_WRITE_ARGS_RE.search(clean):
        return False
    if re.match(r"^git\s+branch\b", lower) and _GIT_BRANCH_WRITE_ARGS_RE.search(clean):
        return False
    return True


def has_masked_exit_code(cmd: str) -> bool:
    """检测命令末尾或子句是否通过 `|| true` / `|| :` / `; true` 掩盖失败退出码。"""
    if not cmd:
        return False
    return bool(re.search(r"(?:\|\|\s*(?:true|:)|;\s*true)\s*(?:$|;|&|\n)", cmd))


def is_readonly_shell_command(cmd: str) -> bool:
    """判断终端命令是否全部由只读排查命令组成（允许 2>&1 与 >/dev/null 无害重定向，排除写入型参数）。"""
    if not cmd or "`" in cmd or "$(" in cmd or "<(" in cmd or ">(" in cmd:
        return False
    stripped = _HARMLESS_REDIRECT_RE.sub(" ", cmd)
    if _has_unquoted_redirect(stripped):
        return False
    segments = _split_shell_segments(stripped)
    if not segments:
        return False
    for seg in segments:
        clean = _strip_env_prefix(seg)
        if not clean or not _is_readonly_segment(clean):
            return False
    return True


def is_test_or_verify_command(cmd: str, config: dict[str, Any]) -> bool:
    """判断终端命令是否属于测试、构建或静态检查验证命令（仅在子命令起始位置匹配）。"""
    if not cmd:
        return False
    custom_cmd = str(config.get("deliveryTestCmd") or "").strip()
    norm_custom = " ".join(custom_cmd.split()) if custom_cmd else ""

    segments = _split_shell_segments(cmd)
    for seg in segments:
        clean = _strip_env_prefix(seg)
        if not clean:
            continue
        if norm_custom and (clean == norm_custom or clean.startswith(norm_custom + " ")):
            return True
        if any(pat.match(clean) for pat in TEST_COMMAND_PATTERNS):
            return True
    if norm_custom and len(segments) > 1:
        norm_cmd = " ".join(cmd.split())
        if norm_custom and (norm_cmd == norm_custom or norm_cmd.startswith(norm_custom + " ")):
            return True
    return False


# 锁内放行时允许剥离的无害重定向（2>&1、>/dev/null、&>/dev/null，严格限定边界防 >/dev/null.evil 绕过）
_HARMLESS_REDIRECT_RE = re.compile(
    r"(?<!>)(?:&>\s*/dev/null|\d*>&\d+|\d*>\s*/dev/null)(?=$|\s|[;|&)])"
)


def is_lock_safe_command(cmd: str, config: dict[str, Any]) -> bool:
    """判定只读覆写/熔断锁/Plan 锁生效时可放行的终端命令：每个子命令均须为只读排查或测试验证命令。"""
    if not cmd or not cmd.strip():
        return False
    # 命令替换可在只读命令内嵌套任意写操作，直接拒绝
    if "`" in cmd or "$(" in cmd or "<(" in cmd or ">(" in cmd:
        return False
    stripped = _HARMLESS_REDIRECT_RE.sub(" ", cmd)
    if _has_unquoted_redirect(stripped):
        return False
    segments = _split_shell_segments(stripped)
    if not segments:
        return False

    custom_cmd = str(config.get("deliveryTestCmd") or "").strip()
    norm_custom = " ".join(custom_cmd.split()) if custom_cmd else ""

    for seg in segments:
        clean = _strip_env_prefix(seg)
        if not clean:
            return False
        if _is_readonly_segment(clean):
            continue
        if any(pat.match(clean) for pat in TEST_COMMAND_PATTERNS):
            continue
        if norm_custom and (clean == norm_custom or clean.startswith(norm_custom + " ")):
            continue
        return False
    return True


_PREDICTIONS_OFF_RE = re.compile(
    r"(?:关闭|关掉|停用|禁用|取消)(?:下一条|下条|消息|输入)?(?:消息)?预测"
    r"|(?:不要|别|不用|无需|停止|不再)(?:开启|打开|启用)(?:下一条|下条|消息|输入)?(?:消息)?预测"
    r"|\b(?:disable|turn\s+off|stop)\s+(?:next[\s-]?(?:prompt[\s-]?)?)?predictions?\b"
    r"|\b(?:don'?t|do\s+not)\s+(?:enable|turn\s+on)\s+(?:next[\s-]?(?:prompt[\s-]?)?)?predictions?\b"
)
_PREDICTIONS_ON_RE = re.compile(
    r"(?:开启|打开|启用)(?:下一条|下条|消息|输入)?(?:消息)?预测"
    r"|\b(?:enable|turn\s+on)\s+(?:next[\s-]?(?:prompt[\s-]?)?)?predictions?\b"
)
_QUOTA_SAVER_OFF_RE = re.compile(
    r"(?:关闭|关掉|停用|禁用|取消)(?:省额|保缓存|省额保缓存)(?:模式)?"
    r"|(?:不要|别|不用|无需|停止|不再)(?:开启|打开|启用)(?:省额|保缓存|省额保缓存)(?:模式)?"
    r"|\b(?:disable|turn\s+off|stop)\s+quota[\s-]?saver(?:\s+mode)?\b"
    r"|\bquota[\s-]?saver\s+off\b"
)
_QUOTA_SAVER_ON_RE = re.compile(
    r"(?:开启|打开|启用)(?:省额|保缓存|省额保缓存)(?:模式)?"
    r"|\b(?:enable|turn\s+on)\s+quota[\s-]?saver(?:\s+mode)?\b"
    r"|\bquota[\s-]?saver\s+on\b"
)
_PREDICTIONS_CLAUSE_SPLIT_RE = re.compile(r"(?:[，,。；;！!？?\n]+|(?<!\w)\.(?!\w)|\.(?=\s|$))")
_PREDICTIONS_META_PREFIX_RE = re.compile(
    r"(?:检查|审核|审查|查看|看下|看看|解释|说明|分析|测试|排查|讨论|关于|什么是|为什么|怎么实现|如何实现|review|check|explain|test|debug)"
)
_PREDICTIONS_ACTION_GUIDE_RE = re.compile(
    r"(?:顺便|然后|同时|并且|请帮我|帮我直接|马上|立即)"
)
_PREDICTIONS_META_SUFFIX_RE = re.compile(
    r"^\s*(?:这个|该|的)?(?:功能|逻辑|正则|实现|代码|开关|特性|需求)"
)


def _is_quoted_match(clause: str, match: re.Match[str]) -> bool:
    """判断匹配片段是否被引号或反引号包裹，避免代码/示例讨论误触发。"""
    start, end = match.span()
    left = clause[start - 1] if start > 0 else ""
    right = clause[end] if end < len(clause) else ""
    if left == "`" or right == "`":
        return True
    return bool(left and right and left in "\"'“‘「『" and right in "\"'”’」』")


def _parse_bool_clause_directive(
    lower: str,
    on_re: re.Pattern[str],
    off_re: re.Pattern[str],
) -> bool | None:
    """按子句解析布尔型口头开关指令，排除否定开启、引号引用与元讨论误触发。"""
    for clause in _PREDICTIONS_CLAUSE_SPLIT_RE.split(lower):
        if not clause.strip():
            continue
        match = off_re.search(clause)
        value: bool | None = False if match else None
        if match is None:
            match = on_re.search(clause)
            if match:
                value = True
        if match is None or value is None:
            continue
        if _is_quoted_match(clause, match):
            continue
        prefix = clause[: match.start()]
        suffix = clause[match.end() :]
        if _PREDICTIONS_META_SUFFIX_RE.search(suffix):
            continue
        if _PREDICTIONS_META_PREFIX_RE.search(prefix) and not _PREDICTIONS_ACTION_GUIDE_RE.search(prefix):
            continue
        return value
    return None


def _parse_predictions_directive(lower: str) -> bool | None:
    """按子句解析下一条消息预测开/关指令，排除否定开启与元讨论误触发。"""
    return _parse_bool_clause_directive(lower, _PREDICTIONS_ON_RE, _PREDICTIONS_OFF_RE)


def _parse_quota_saver_directive(lower: str) -> bool | None:
    """按子句解析省额保缓存模式开/关指令，排除否定开启与元讨论误触发。"""
    return _parse_bool_clause_directive(lower, _QUOTA_SAVER_ON_RE, _QUOTA_SAVER_OFF_RE)


_DIRECTIVE_NEG_PREFIX_RE = re.compile(
    r"(?:不要|别|不用|无需|禁止|切勿|不能|未|不|don'?t|do\s+not|never)\s*$"
)
_SKIP_TESTS_RE = re.compile(r"(?:这次)?跳过测试|不用跑测试|\bskip\s+tests?\b")
_SKIP_PLAN_REVIEW_RE = re.compile(r"(?:这次)?跳过计划(?:冷)?审(?:查)?|不用计划(?:冷)?审|\bskip\s+plan\s+review\b")
_ALLOW_TEST_WEAKENING_RE = re.compile(r"允许删改(?:测试)?断言|允许跳过测试|\ballow\s+test\s+weakening\b")
_READONLY_RE = re.compile(r"只看别改|只分析不修改|不要改代码|\bread[\s-]?only\b")
_SKIP_APPROVAL_RE = re.compile(r"跳过审批|直接改|\bskip\s+approval\b")
_UNLOCK_BREAKER_RE = re.compile(r"解除熔断|解锁熔断|解除锁定|\bunlock\s+(?:the\s+)?(?:circuit\s+)?breaker\b")
_APPROVAL_STANDALONE_RE = re.compile(
    r"^(?:批准|同意|确认|通过了?|可以执行|好的?执行|ok|lgtm|approved?|proceed)$"
)
_APPROVAL_EXPLICIT_RE = re.compile(
    r"(?:批准|同意|确认)(?:该|此|这个|以上|上述)?(?:计划|方案|执行|修改)"
    r"|按(?:照)?(?:此|该|这个)?计划(?:执行|做|开始|实施)"
    r"|开始按计划|确认执行"
    r"|\bapprove\s+(?:the\s+)?plan\b|\bimplement\s+the\s+plan\b|\blgtm\b"
)


def _match_safe_clause(lower: str, pattern: re.Pattern[str]) -> bool:
    """在子句级别安全匹配指令，过滤引号引用、否定前置词与元讨论语句。"""
    for clause in _PREDICTIONS_CLAUSE_SPLIT_RE.split(lower):
        stripped = clause.strip()
        if not stripped:
            continue
        match = pattern.search(stripped)
        if not match:
            continue
        if _is_quoted_match(stripped, match):
            continue
        prefix = stripped[: match.start()]
        suffix = stripped[match.end() :]
        if _DIRECTIVE_NEG_PREFIX_RE.search(prefix):
            continue
        if _PREDICTIONS_META_SUFFIX_RE.search(suffix):
            continue
        if _PREDICTIONS_META_PREFIX_RE.search(prefix) and not _PREDICTIONS_ACTION_GUIDE_RE.search(prefix):
            continue
        return True
    return False


def _match_plan_approval(lower: str) -> bool:
    """仅匹配明确批准计划的独立短确认或显式执行短语，杜绝“通过策略模式重构”误解锁。"""
    for clause in _PREDICTIONS_CLAUSE_SPLIT_RE.split(lower):
        stripped = clause.strip()
        if not stripped:
            continue
        if _APPROVAL_STANDALONE_RE.match(stripped):
            return True
        match = _APPROVAL_EXPLICIT_RE.search(stripped)
        if not match:
            continue
        if _is_quoted_match(stripped, match):
            continue
        prefix = stripped[: match.start()]
        suffix = stripped[match.end() :]
        if _DIRECTIVE_NEG_PREFIX_RE.search(prefix):
            continue
        if _PREDICTIONS_META_SUFFIX_RE.search(suffix):
            continue
        if _PREDICTIONS_META_PREFIX_RE.search(prefix) and not _PREDICTIONS_ACTION_GUIDE_RE.search(prefix):
            continue
        return True
    return False


def parse_turn_directives(user_text: str) -> dict[str, Any]:
    """解析用户当轮文本中的口头覆写指令与审批/只读信号。"""
    text = str(user_text or "").strip()
    lower = text.lower()
    directives: dict[str, Any] = {
        "skipTests": _match_safe_clause(lower, _SKIP_TESTS_RE),
        "skipPlanReview": _match_safe_clause(lower, _SKIP_PLAN_REVIEW_RE),
        "allowTestWeakening": _match_safe_clause(lower, _ALLOW_TEST_WEAKENING_RE),
        "readOnlyOnly": _match_safe_clause(lower, _READONLY_RE),
        "skipApproval": _match_safe_clause(lower, _SKIP_APPROVAL_RE),
        "unlockBreaker": _match_safe_clause(lower, _UNLOCK_BREAKER_RE),
        "isApproval": _match_plan_approval(lower),
        "isReadOnlyPrompt": False,
    }

    if re.search(r"(?:这次)?(?:不用|不要|关闭)重试|\bno\s+retry\b", lower):
        directives["maxRetries"] = 0
    else:
        match = re.search(r"(?:这次)?最多重试\s*(\d+)\s*次|\bmax\s+retr(?:y|ies)\s*(\d+)\b", lower)
        if match:
            raw_num = match.group(1) or match.group(2)
            try:
                directives["maxRetries"] = max(0, min(50, int(raw_num)))
            except ValueError:
                pass

    pred_directive = _parse_predictions_directive(lower)
    if pred_directive is not None:
        directives["nextPromptPredictions"] = pred_directive

    quota_directive = _parse_quota_saver_directive(lower)
    if quota_directive is not None:
        directives["quotaSaverMode"] = quota_directive

    # 判定是否为纯问答或只读查看请求（用于 plan_first 模式下避免误锁纯提问）
    if not text or re.search(
        r"^(为什么|怎么看|解释|说明|介绍|看看|帮我看看|查一下|列出|what|why|how|explain|show|list)\b",
        lower,
    ):
        if not re.search(r"(修改|新增|实现|重构|修复|删除|开发|加上|加上去|fix|implement|refactor|add|edit)", lower):
            directives["isReadOnlyPrompt"] = True

    return directives


# 五大路由模式专属徽章定义（供 Hook 零 Token 提示、常驻规则与面板共用）
MODE_BADGES: dict[str, dict[str, str]] = {
    "L0": {"icon": "⚡", "label": "L0 直出", "badge": "⚡ [AGY Pilot · L0 直出]"},
    "L1": {"icon": "🧭", "label": "L1 澄清 · /grill-me", "badge": "🧭 [AGY Pilot · L1 澄清 · /grill-me]"},
    "L2": {"icon": "🗺️", "label": "L2 规划 · /plan", "badge": "🗺️ [AGY Pilot · L2 规划 · /plan]"},
    "L3": {"icon": "🧩", "label": "L3 多Agent", "badge": "🧩 [AGY Pilot · L3 多Agent]"},
    "L4": {"icon": "🛡️", "label": "L4 熔断诊断", "badge": "🛡️ [AGY Pilot · L4 熔断诊断]"},
}


def estimate_turn_mode(
    user_text: str,
    config: dict[str, Any],
    directives: dict[str, Any],
    session: dict[str, Any],
) -> str:
    """纯本地启发式预判当前输入所属的路由轨道 (L0–L4)，供零 Token Hook 状态条使用。"""
    text = str(user_text or "").strip()
    lower = text.lower()

    breaker_tripped = bool(
        session.get("circuitBreakerTripped")
        and config.get("circuitBreakerMode", "force_ask") != "off"
    )
    if breaker_tripped or re.search(
        r"(死锁|竞态|内存泄漏|死循环|崩溃根因|deadlock|race\s+condition|memory\s+leak|\boom\b)",
        lower,
    ):
        return "L4"

    if directives.get("readOnlyOnly") or directives.get("isReadOnlyPrompt"):
        return "L0"

    if re.search(
        r"(并行|多模块|同时开发|拆解|批量|子\s*agent|subagent|\bswarm\b)",
        lower,
    ):
        return "L3"

    if (
        config.get("routingMode") == "plan_first"
        or (session.get("planLockActive") and not session.get("planApproved"))
        or re.search(
            r"(重构|架构|方案|计划|设计|新增模块|跨文件|迁移|开发一个|\brefactor\b|\barchitect)",
            lower,
        )
    ):
        return "L2"

    if re.search(
        r"(怎么做更好|选型|不确定|纠结|哪个模式|怎么选|帮我决定|or\s+should\s+i)",
        lower,
    ):
        return "L1"

    return "L0"
