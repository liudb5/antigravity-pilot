"""Only persist a recognizable, non-secret command label and a short opaque identifier."""
from __future__ import annotations

import hashlib
import re

_ASSIGN = re.compile(
    r"""(?ix)(?:\b(?:[a-z][\w.-]*?(?:password|passphrase|secret|token|cookie|api[_-]?key|authorization)|"""
    r"""password|passphrase|secret|token|cookie|api[_-]?key|authorization|bearer|[a-z_]\w*(?==))\b"""
    r"""[\s"']*(?:[:=]\s*|\s+)(?:bearer\s+|basic\s+)?)(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
)
_SECRET = re.compile(r"(?i)\b(?:sk-|gh[pousr]_|github_pat_|AKIA|eyJ)[a-z0-9./_=-]{12,}|[a-z]+://[^\s]+")
_SAFE_COMMAND = re.compile(
    r"^(?:(?:python3? -m )?(?:pytest|unittest)(?: -[qvx]+)?"
    r"|(?:npm|pnpm|yarn|bun) (?:run )?(?:test|lint|typecheck|check)(?::(?:e2e|unit|integration|ci|all|smoke))?"
    r"|(?:go|gradle|mvn) test|cargo (?:test|clippy|check)|(?:npx )?(?:jest|vitest|tsc)"
    r"|ruff check|mypy|pyright|flake8|eslint|agy plugin validate)(?=\s|$)"
)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:20]


def redact(text: str) -> str:
    def hide(match: re.Match) -> str:
        return match[0] if re.fullmatch(r"skip=\d+", match[0]) else "[已隐藏]"
    return _SECRET.sub("[已隐藏]", _ASSIGN.sub(hide, text)).replace("\n", " ").replace("\r", " ")


def command_label(command: str) -> str:
    """Do not try to guess which arguments are safe, especially for custom commands."""
    command = " ".join(command.split())
    if not command:
        return ""
    match = _SAFE_COMMAND.match(command)
    prefix = match.group() if match else "项目检查"
    if prefix == command or re.fullmatch(re.escape(prefix) + r" … #[0-9a-f]{6}", command):
        return command
    return prefix + " … #" + fingerprint(command)[:6]


def safe_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    if norm.rsplit("/", 1)[-1] in (".env.example", ".env.sample", ".env.template"):
        norm = norm.rsplit(".env.", 1)[0]
    return not any(part in norm for part in (
        ".env", ".ssh/", ".aws/", ".kube/", ".docker/", ".netrc", "_netrc", ".npmrc",
        ".pypirc", ".git-credentials", "id_rsa", "id_ed25519", "credential", "secret", "token", ".pem",
        ".key", ".p12", "\n", "\r", chr(96),
    ))


def public_config(config: dict) -> dict:
    """Do not echo sensitive options when displaying older user-supplied config."""
    visible = {k: v for k, v in config.items() if not k.startswith("_")}
    return {**visible, "deliveryTestCmd": redact(config.get("deliveryTestCmd", "")),
            "requiredChecks": [redact(v) for v in config.get("requiredChecks", [])]}
