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
