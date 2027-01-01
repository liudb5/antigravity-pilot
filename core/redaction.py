"""Only persist a recognizable, non-secret command label and a short opaque identifier."""
from __future__ import annotations

import hashlib
import re

# 多数 Hook 只需要 fingerprint。由 re 在首次实际脱敏或生成标签时编译并缓存规则。
_SECRET_KEY_RE = re.compile(
    r"(?i)(?:password|passphrase|passwd|secret|token|cookie|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|bearer|(?<![a-z])(?:auth|dsn)(?![a-z]))"
)
_SCALAR_ASSIGN_RHS_RE = re.compile(r"(?i)^(?:-?\d+|true|false|on|off|yes|no)$")
_ASSIGN = (
    r"""(?ix)(?:"""
    r"""(?:^|(?<=\s))--?[a-z0-9_.-]*?(?:password|passphrase|passwd|secret|token|cookie|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|bearer|(?<![a-z])(?:auth|dsn)(?![a-z]))[\w.-]*(?:[:=]\s*|\s+(?:bearer\s+|basic\s+)?)"""
    r"""|\b[a-z][\w.-]*?(?:password|passphrase|passwd|secret|token|cookie|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|(?<![a-z])(?:auth|dsn)(?![a-z]))[\w.-]*[\s"']*[:=]\s*(?:bearer\s+|basic\s+)?"""
    r"""|\b(?:password|passphrase|passwd|secret|token|cookie|api[_-]?key|authorization|bearer)\b[\s"']*(?:[:=]\s*|\s+)(?:bearer\s+|basic\s+)?"""
    r"""|(?<![-\w.])[a-z_]\w*(?==)\s*=\s*"""
    r""")(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
)
_SECRET = r"(?i)\b(?:sk-|gh[pousr]_|github_pat_|AKIA|eyJ)[a-z0-9./_=-]{12,}|[a-z]+://[^\s]+"
_TEXT_TOKEN = r"""[^\s,;:(){}\[\]<>"'\x60，。；：（）【】、]+"""
_SAFE_COMMAND = (
    r"^(?:(?:python3? -m )?(?:pytest|unittest)(?: -[qvx]+)?"
    r"|(?:npm|pnpm|yarn|bun) (?:run )?(?:test|lint|typecheck|check)(?::(?:e2e|unit|integration|ci|all|smoke))?"
    r"|(?:go|gradle|mvn) test|cargo (?:test|clippy|check)|(?:npx )?(?:jest|vitest|tsc)"
    r"|ruff check|mypy|pyright|flake8|eslint|agy plugin validate)(?=\s|$)"
)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:20]


def redact(text: str) -> str:
    def hide(match: re.Match) -> str:
        raw = match.group(0)
        if "=" in raw:
            lhs, rhs = raw.split("=", 1)
            if not _SECRET_KEY_RE.search(lhs) and _SCALAR_ASSIGN_RHS_RE.fullmatch(rhs.strip()):
                return raw
        return "[已隐藏]"
    text = re.sub(_SECRET, "[已隐藏]", re.sub(_ASSIGN, hide, text)).replace("\n", " ").replace("\r", " ")
    if "." in text or "/" in text or "\\" in text:
        def hide_path(match: re.Match) -> str:
            token = match.group()
            path = token.rsplit("=", 1)[-1].rstrip(".")
            has_sep = "/" in path or "\\" in path
            if (has_sep and not safe_path(path)) or (not has_sep and _is_credential_filename(path.lower())):
                return "[已隐藏]"
            return token
        text = re.sub(_TEXT_TOKEN, hide_path, text)
    return text


def command_label(command: str) -> str:
    """Do not try to guess which arguments are safe, especially for custom commands."""
    raw = command.strip()
    if not raw:
        return ""
    # 无引号命令折叠多余空白以保持标准命令标签；含引号命令保留原样以区分参数值
    text = raw if ("'" in raw or '"' in raw) else " ".join(raw.split())
    match = re.match(_SAFE_COMMAND, text)
    prefix = match.group() if match else "项目检查"
    if prefix == text or re.fullmatch(re.escape(prefix) + r" … #[0-9a-f]{6}", text):
        return text
    return prefix + " … #" + fingerprint(raw)[:6]


ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist", ".env.schema", "env.example"})
_SECRET_DIRS = frozenset({".ssh", ".aws", ".kube", ".docker", ".gnupg"})
_SECRET_FILES = frozenset({".netrc", "_netrc", ".npmrc", ".pypirc", ".git-credentials"})
_SECRET_EXTS = (".pem", ".key", ".p12", ".pfx")
_SECRET_WORDS = ("credential", "secret", "token")
_BACKUP_SUFFIX = r"(?:\.(?:bak|backup|old|orig|save|copy|tmp)(?:\.\d+)?|~)+$"
# 源码/文档文件名含关键词（tokenizer.py、secret_manager.py）本身不是凭据，路径可以记录
CODE_AND_DOC_EXTENSIONS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".c", ".cpp", ".h",
    ".hpp", ".cs", ".rb", ".php", ".swift", ".vue", ".svelte", ".md", ".rst", ".html", ".css", ".scss",
    ".mts", ".cts", ".dart", ".lua", ".gd", ".kts", ".scala", ".sql", ".sh", ".bash", ".zsh", ".ps1",
})


def _is_credential_filename(name: str) -> bool:
    """判断单个文件名（含备份后缀）本身是否属于凭据或环境文件。"""
    if name in ENV_TEMPLATES:
        return False
    base = re.sub(_BACKUP_SUFFIX, "", name)
    return (base in _SECRET_FILES or ".env." in base
            or base.startswith((".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"))
            or base.endswith((".env",) + _SECRET_EXTS))


def safe_path(path: str) -> bool:
    """按目录段与文件名判断路径能否持久化，避免子串误伤 tokenizer.py 等普通源码。"""
    if any(ch in path for ch in ("\n", "\r", chr(96))):
        return False
    parts = [p for p in path.replace("\\", "/").lower().split("/") if p]
    if not parts:
        return False
    name = parts[-1]
    if any(p in _SECRET_DIRS for p in parts):
        return False
    if name in ENV_TEMPLATES:
        return True
    if _is_credential_filename(name):
        return False
    name = re.sub(_BACKUP_SUFFIX, "", name)
    ext = name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""
    if f".{ext}" in CODE_AND_DOC_EXTENSIONS:
        return True
    return not any(word in p for p in parts for word in _SECRET_WORDS)


_PROJECT_MULTI_RE = re.compile(r"^(.+?) \+(\d+)$")


def safe_project_name(name: str, max_len: int = 48) -> str:
    """清洗单段工作区/项目目录基名，拒绝路径分隔符、控制字符与敏感目录名。"""
    if not isinstance(name, str):
        return ""
    cleaned = " ".join(name.strip().split())
    if not cleaned or cleaned in (".", ".."):
        return ""
    if "/" in cleaned or "\\" in cleaned or chr(96) in cleaned:
        return ""
    if any(ord(ch) < 32 for ch in name):
        return ""
    # 拒绝 Windows 裸盘符根（如 C:）
    if len(cleaned) == 2 and cleaned[1] == ":" and cleaned[0].isalpha():
        return ""
    if not safe_path(cleaned):
        return ""
    if "[已隐藏]" in redact(cleaned):
        return ""
    return cleaned[:max_len]


def safe_project_label(label: str) -> str:
    """校验持久化或展示用的项目标签（支持单项目名或 'projA +N' 多工作区格式）。"""
    if not isinstance(label, str):
        return ""
    raw = label.strip()
    if not raw or len(raw) > 64 or any(ord(ch) < 32 for ch in label):
        return ""
    match = _PROJECT_MULTI_RE.match(raw)
    if match:
        extra = int(match.group(2))
        if extra < 1 or extra > 999 or match.group(2).startswith("0"):
            return ""
        base = safe_project_name(match.group(1), max_len=48)
        return f"{base} +{extra}" if base else ""
    return safe_project_name(raw, max_len=48)


def public_config(config: dict) -> dict:
    """Do not echo sensitive options when displaying older user-supplied config."""
    visible = {k: v for k, v in config.items() if not k.startswith("_")}
    return {**visible, "deliveryTestCmd": redact(config.get("deliveryTestCmd", "")),
            "requiredChecks": [redact(v) for v in config.get("requiredChecks", [])]}


# 高置信工具输出凭据脱敏规则（懒编译，严格保留换行、退出码与常规日志/URL，零误伤普通 key=val）
_OUTPUT_REDACTION_PATTERNS: dict[str, re.Pattern[str]] | None = None
_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Za-z_]\w*|\*{3,}|x{4,}|0{8,}|123456\d*"
    r"|(?:your|my|test|mock|fake|dummy|sample|example|placeholder|changeme|replace[_-]?me|redacted|todo|tbd|none|null|true|false|undefined)[A-Za-z0-9_.-]*)$"
)


def _get_output_redaction_patterns() -> dict[str, re.Pattern[str]]:
    global _OUTPUT_REDACTION_PATTERNS
    if _OUTPUT_REDACTION_PATTERNS is None:
        _OUTPUT_REDACTION_PATTERNS = {
            "private_key": re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
            ),
            # 兜底被终端截断、缺少 END 尾的私钥块：要求头后紧跟连续多行 Base64 密文或单行标准长 PEM 首行，零误伤文档示例
            "private_key_truncated": re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?\n"
                r"(?:[ \t]*(?:Proc-Type|DEK-Info):[^\r\n]*\r?\n){0,4}"
                r"(?:[ \t]*\r?\n)?"
                r"(?:(?:[ \t]*[A-Za-z0-9+/]{20,}={0,2}[ \t]*\r?\n){1,}[ \t]*[A-Za-z0-9+/]{8,}={0,2}"
                r"|[ \t]*[A-Za-z0-9+/]{48,}={0,2})[ \t]*(?=\r?\n|$)"
            ),
            "provider_token": re.compile(
                r"(?<![A-Za-z0-9_/-])(?:"
                r"sk-ant-[A-Za-z0-9_-]{20,}"
                r"|sk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}"
                r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
                r"|gh[pousr]_[A-Za-z0-9]{20,}"
                r"|github_pat_[A-Za-z0-9_]{20,}"
                r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
                r"|AIza[0-9A-Za-z_-]{35}"
                r"|xox[baprs]-[0-9A-Za-z-]{10,}"
                r"|(?:hf|npm)_[A-Za-z0-9]{20,}"
                r"|pypi-[A-Za-z0-9_-]{24,}"
                r")(?![A-Za-z0-9_-])"
            ),
            "jwt": re.compile(
                r"(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_.-])"
            ),
            "auth_header": re.compile(
                r"(?i)(\bAuthorization\s*[:=]\s*(?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=-]{12,})"
            ),
            "dsn_password": re.compile(
                r"(?i)(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@\"'`]+:)([^@\s/\"'`]{4,})(@)"
            ),
            "secret_env": re.compile(
                r"(?m)^([ \t]*(?:export[ \t]+)?(?!(?:TEST|MOCK|FAKE|DUMMY|SAMPLE|EXAMPLE)_)"
                r"[A-Z][A-Z0-9_]*?(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|SIGNING_KEY)[A-Z0-9_]*[ \t]*=[ \t]*)"
                r"(\"[^\r\n\"]{8,}\"|'[^\r\n']{8,}'|[^\s#\"'`]{8,})"
            ),
        }
    return _OUTPUT_REDACTION_PATTERNS


def _is_placeholder_secret(raw_val: str) -> bool:
    """过滤明显占位符、模板变量引用与掩码星号，避免对示例输出误报脱敏。"""
    val = raw_val.strip().strip("\"'")
    if not val or val.startswith("[REDACTED:") or "[已隐藏]" in val:
        return True
    if _PLACEHOLDER_VALUE_RE.fullmatch(val):
        return True
    if set(val) <= {"*", "•", "x", "X", "."}:
        return True
    return False


def redact_tool_output(text: str) -> tuple[str, list[str]]:
    """对工具多行输出执行高置信凭据脱敏，返回 (脱敏后文本, 命中类别有序去重列表)。

    严格保留换行、退出码首行与常规代码/日志/URL；未命中任何高置信凭据时原样返回且类别列表为空。
    """
    if not isinstance(text, str) or len(text) < 16:
        return (text if isinstance(text, str) else ""), []

    patterns = _get_output_redaction_patterns()
    out = text
    hits: list[str] = []

    if patterns["private_key"].search(out):
        out = patterns["private_key"].sub("[REDACTED:private_key]", out)
        hits.append("private_key")
    if patterns["private_key_truncated"].search(out):
        out = patterns["private_key_truncated"].sub("[REDACTED:private_key]", out)
        if "private_key" not in hits:
            hits.append("private_key")

    for cat in ("provider_token", "jwt"):
        pat = patterns[cat]
        if pat.search(out):
            out = pat.sub(f"[REDACTED:{cat}]", out)
            hits.append(cat)

    auth_hit = False

    def _sub_auth(m: re.Match[str]) -> str:
        nonlocal auth_hit
        if _is_placeholder_secret(m.group(2)):
            return m.group(0)
        auth_hit = True
        return f"{m.group(1)}[REDACTED:auth_header]"

    out = patterns["auth_header"].sub(_sub_auth, out)
    if auth_hit:
        hits.append("auth_header")

    dsn_hit = False

    def _sub_dsn(m: re.Match[str]) -> str:
        nonlocal dsn_hit
        if _is_placeholder_secret(m.group(2)):
            return m.group(0)
        dsn_hit = True
        return f"{m.group(1)}[REDACTED:dsn_password]{m.group(3)}"

    out = patterns["dsn_password"].sub(_sub_dsn, out)
    if dsn_hit:
        hits.append("dsn_password")

    env_hit = False

    def _sub_env(m: re.Match[str]) -> str:
        nonlocal env_hit
        raw_val = m.group(2)
        if _is_placeholder_secret(raw_val):
            return m.group(0)
        env_hit = True
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
            return f"{m.group(1)}{raw_val[0]}[REDACTED:secret_env]{raw_val[-1]}"
        return f"{m.group(1)}[REDACTED:secret_env]"

    out = patterns["secret_env"].sub(_sub_env, out)
    if env_hit:
        hits.append("secret_env")

    return out, hits
