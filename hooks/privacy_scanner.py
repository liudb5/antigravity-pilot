"""AGY Pilot 离线零外联静态扫描器（AST + HTML 正则审计）。"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

# 严格禁止在运行时代码中出现的网络与远程通信模块
FORBIDDEN_NETWORK_MODULES: frozenset[str] = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "ssl",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "nntplib",
        "telnetlib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
        "websocket",
        "tornado",
        "paramiko",
        "grpc",
    }
)

# 仅扫描插件运行时与工具代码（排除前端构建依赖 node_modules）
PYTHON_SCAN_DIRS = ("core", "hooks", "mcp", "scripts")

HTML_EXTERNAL_CHECKS: list[tuple[str, re.Pattern[str]]] = [
    ("external_script_src", re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']https?://""", re.IGNORECASE)),
    ("external_link_href", re.compile(r"""<link\b[^>]*\bhref\s*=\s*["']https?://""", re.IGNORECASE)),
    ("external_img_src", re.compile(r"""<img\b[^>]*\bsrc\s*=\s*["']https?://""", re.IGNORECASE)),
    ("external_css_url", re.compile(r"""url\(\s*["']?https?://""", re.IGNORECASE)),
    ("browser_fetch_any", re.compile(r"""\bfetch\s*\(""")),
    ("browser_send_beacon", re.compile(r"""\bnavigator\.sendBeacon\b""")),
    ("browser_event_source", re.compile(r"""\bnew\s+EventSource\b""")),
    ("browser_xhr_or_ws", re.compile(r"""\b(XMLHttpRequest|new\s+WebSocket)\b""")),
]

OUTBOUND_CLI_RE = re.compile(r"""\b(curl|wget|nc|ncat|socat|scp|sftp|rsync)\b""")


def _call_func_name(node: ast.Call) -> str:
    """提取 AST 函数调用的名称（如 __import__ / importlib.import_module / subprocess.run）。"""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def _extract_string_literals(node: ast.AST) -> list[str]:
    """提取 AST 节点中的直接字符串常量（或字符串列表元素）。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                items.append(elt.value)
        return items
    return []


def scan_python_tree(plugin_root: Path) -> tuple[int, list[dict[str, Any]]]:
    """使用 AST 遍历全部 Python 模块，检测是否存在网络库导入、动态导入或外联子进程调用。"""
    scanned = 0
    violations: list[dict[str, Any]] = []
    for rel_dir in PYTHON_SCAN_DIRS:
        target_dir = plugin_root / rel_dir
        if not target_dir.is_dir():
            continue
        for py_file in sorted(target_dir.rglob("*.py")):
            scanned += 1
            rel_path = py_file.relative_to(plugin_root).as_posix()
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel_path)
            except (OSError, SyntaxError) as exc:
                violations.append(
                    {"file": rel_path, "line": 0, "module": "<parse-error>", "detail": str(exc)}
                )
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top_pkg = alias.name.split(".")[0]
                        if top_pkg in FORBIDDEN_NETWORK_MODULES:
                            violations.append(
                                {
                                    "file": rel_path,
                                    "line": node.lineno,
                                    "module": alias.name,
                                    "detail": f"禁止导入网络模块: {alias.name}",
                                }
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top_pkg = node.module.split(".")[0]
                    if top_pkg in FORBIDDEN_NETWORK_MODULES:
                        violations.append(
                            {
                                "file": rel_path,
                                "line": node.lineno,
                                "module": node.module,
                                "detail": f"禁止导入网络模块: {node.module}",
                            }
                        )
                elif isinstance(node, ast.Call):
                    call_name = _call_func_name(node)
                    if call_name in ("__import__", "importlib.import_module") and node.args:
                        for arg_str in _extract_string_literals(node.args[0]):
                            top_pkg = arg_str.split(".")[0]
                            if top_pkg in FORBIDDEN_NETWORK_MODULES:
                                violations.append(
                                    {
                                        "file": rel_path,
                                        "line": node.lineno,
                                        "module": arg_str,
                                        "detail": f"禁止动态导入网络模块: {arg_str}",
                                    }
                                )
                    elif call_name in (
                        "os.system",
                        "os.popen",
                        "subprocess.run",
                        "subprocess.Popen",
                        "subprocess.call",
                        "subprocess.check_call",
                        "subprocess.check_output",
                    ) and node.args:
                        arg_strs = _extract_string_literals(node.args[0])
                        joined = " ".join(arg_strs)
                        if joined and OUTBOUND_CLI_RE.search(joined):
                            violations.append(
                                {
                                    "file": rel_path,
                                    "line": node.lineno,
                                    "module": call_name,
                                    "detail": f"禁止通过子进程调用外联工具: {call_name}",
                                }
                            )
    return scanned, violations


def scan_panel_html(plugin_root: Path) -> tuple[bool, int, list[dict[str, Any]]]:
    """扫描单文件面板 HTML 是否存在外部网络资源或主动外联 API 调用。"""
    panel_path = plugin_root / "mcp" / "panel" / "panel.html"
    if not panel_path.is_file():
        return (
            False,
            0,
            [{"file": "mcp/panel/panel.html", "rule": "missing_file", "detail": "面板文件尚未构建"}],
        )

    content = panel_path.read_text(encoding="utf-8")
    size_bytes = len(content.encode("utf-8"))
    violations: list[dict[str, Any]] = []
    for rule_name, pattern in HTML_EXTERNAL_CHECKS:
        if pattern.search(content):
            violations.append(
                {
                    "file": "mcp/panel/panel.html",
                    "rule": rule_name,
                    "detail": f"命中外部资源或外联 API 规则: {rule_name}",
                }
            )
    csp = re.search(r"""<meta\s+http-equiv=["']Content-Security-Policy["']\s+content="([^"]+)"\s*/?>""",
                    content, re.I)
    allowed = {"default-src 'none'", "script-src 'unsafe-inline'", "style-src 'unsafe-inline'",
               "img-src data:", "base-uri 'none'", "form-action 'none'", "connect-src 'none'"}
    directives = {d.strip() for d in csp.group(1).split(";") if d.strip()} if csp else set()
    if "default-src 'none'" not in directives or not directives.issubset(allowed):
        violations.append({"file": "mcp/panel/panel.html", "rule": "missing_csp",
                           "detail": "面板缺少离线内容安全策略，或含未获允许的指令"})
    if size_bytes >= 1024 * 1024:
        violations.append(
            {
                "file": "mcp/panel/panel.html",
                "rule": "size_limit",
                "detail": f"面板体积超限 ({size_bytes} bytes >= 1 MiB)",
            }
        )
    return True, size_bytes, violations


# 与 ui-src/build.mjs 保持完全一致的面板源码哈希输入清单
PANEL_HASH_SOURCES: tuple[str, ...] = (
    "ui-src/app.js",
    "ui-src/constants.js",
    "ui-src/delivery.js",
    "ui-src/session_guide.js",
    "ui-src/views.js",
    "ui-src/index.html",
    "ui-src/styles.css",
    "ui-src/build.mjs",
)
_PANEL_HASH_STAMP_RE = re.compile(r"<!--\s*agy-pilot-src-hash:([0-9a-f]{64})\s*-->")


def read_plugin_version(plugin_root: Path) -> str:
    """从 plugin.json 读取版本号（版本号唯一来源），缺失时返回 0.0.0。"""
    try:
        data = json.loads((plugin_root / "plugin.json").read_text(encoding="utf-8"))
        ver = data.get("version") if isinstance(data, dict) else None
        return ver if isinstance(ver, str) and ver else "0.0.0"
    except (OSError, ValueError):
        return "0.0.0"


def compute_panel_src_hash(plugin_root: Path) -> str | None:
    """按与 build.mjs 相同规则计算面板源码哈希；安装副本缺少 ui-src 时返回 None。"""
    hasher = hashlib.sha256()
    for rel in PANEL_HASH_SOURCES:
        src = plugin_root / rel
        if not src.is_file():
            return None
        text = src.read_bytes().decode("utf-8").replace("\r\n", "\n")
        hasher.update(f"{rel}\n{text}\n".encode("utf-8"))
    hasher.update(f"version:{read_plugin_version(plugin_root)}\n".encode("utf-8"))
    return hasher.hexdigest()


def check_panel_freshness(plugin_root: Path) -> dict[str, Any]:
    """比对 panel.html 内嵌哈希戳与当前源码哈希，判断预打包面板是否过期（不依赖文件修改时间）。"""
    expected = compute_panel_src_hash(plugin_root)
    panel_path = plugin_root / "mcp" / "panel" / "panel.html"
    embedded: str | None = None
    if panel_path.is_file():
        match = _PANEL_HASH_STAMP_RE.search(panel_path.read_text(encoding="utf-8"))
        embedded = match.group(1) if match else None
    if expected is None:
        return {"checked": False, "fresh": None, "expected": None, "embedded": embedded}
    return {
        "checked": True,
        "fresh": embedded == expected,
        "expected": expected,
        "embedded": embedded,
    }


def run_privacy_audit(plugin_root: Path) -> dict[str, Any]:
    """执行完整的本地零外联静态审计并返回结构化报告。"""
    py_count, py_violations = scan_python_tree(plugin_root)
    html_exists, html_bytes, html_violations = scan_panel_html(plugin_root)
    passed = len(py_violations) == 0 and html_exists and len(html_violations) == 0
    return {
        "passed": passed,
        "zeroNetworkGuarantee": passed,
        "pythonFilesScanned": py_count,
        "pythonViolations": py_violations,
        "panelHtmlExists": html_exists,
        "panelHtmlBytes": html_bytes,
        "htmlViolations": html_violations,
        "cspPolicy": "default-src 'none' (no connectDomains/resourceDomains)",
    }
