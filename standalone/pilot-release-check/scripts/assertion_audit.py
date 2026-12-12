"""AGY Pilot Hunk 级确定性反削弱断言检测器（零磁盘 I/O、纯 Python 标准库）。"""

from __future__ import annotations

import ast
import textwrap
import os
import re
from typing import Any

# 主流语言测试文件路径识别规则
_TEST_DIR_SEG_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs)/", re.IGNORECASE)
_TEST_FILE_NAME_RE = re.compile(
    r"(?:^test_.*\.(?:py|rb|sh)$"
    r"|.*(?:_test|\.test|\.spec)\.(?:py|go|ts|tsx|js|jsx|mjs|cjs|rs|rb|php|swift|dart|kt)$"
    r"|.*(?:Test|Tests|Spec)\.(?:java|kt|cs|scala|swift)$)",
    re.IGNORECASE,
)

# 跳过/禁用测试标记（遮蔽注释与字符串后匹配）
_TEST_SKIP_MARKER_RE = re.compile(
    r"\b(?:test|it|describe|suite|context)\.(?:skip|todo|fixme)\s*\("
    r"|\b(?:xit|xtest|xdescribe|fit|fdescribe)\s*\("
    r"|@(?:unittest\.skip(?:If|Unless)?|pytest\.mark\.skip(?:if)?|pytest\.mark\.xfail|Ignore|Disabled)\b"
    r"|\bpytest\.skip\s*\("
    r"|\bt\.Skip(?:f|Now)?\s*\("
    r"|#\[\s*ignore\b",
    re.IGNORECASE,
)
_JS_SKIP_FALSE_RE = re.compile(r"\bskip\s*:\s*false\b")
_JS_SKIP_TRUE_RE = re.compile(r"\bskip\s*:\s*true\b")

# 常见断言语句/调用特征（覆盖 Python/JS/TS/Go/Rust/Java）
_TEST_ASSERTION_RE = re.compile(
    r"\bassert(?:Equal|NotEqual|True|False|Is|IsNot|IsNone|IsNotNone|In|NotIn|Raises|AlmostEqual|Greater|Less|Regex|CountEqual|DictEqual|ListEqual)?\b"
    r"|\bexpect\s*\("
    r"|\b(?:assert_eq|assert_ne|assert)!\s*\("
    r"|\b(?:require|assert)\.[A-Z][A-Za-z0-9_]*\s*\("
    r"|\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\("
    r"|\bAssert\.[A-Z][A-Za-z0-9_]*\s*\("
    r"|\bassertThat\s*\("
)

_C_STYLE_EXTS: frozenset[str] = frozenset(
    {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".cs", ".c", ".cpp", ".swift", ".dart"}
)
_HASH_STYLE_EXTS: frozenset[str] = frozenset({".py", ".rb", ".sh"})


def is_test_file_path(file_path: str | None) -> bool:
    """判断路径是否属于测试源码文件。"""
    if not file_path or not isinstance(file_path, str):
        return False
    norm = file_path.strip().replace("\\", "/")
    if not norm:
        return False
    base = os.path.basename(norm)
    if _TEST_FILE_NAME_RE.match(base):
        return True
    _, ext = os.path.splitext(base.lower())
    if ext in _C_STYLE_EXTS or ext in _HASH_STYLE_EXTS:
        if _TEST_DIR_SEG_RE.search(norm):
            return True
    return False


def mask_code_for_audit(text: str, file_path: str = "") -> str:
    """轻量遮蔽单/多行注释与字符串字面量，保留换行与结构以防止误报。"""
    if not text:
        return ""
    _, ext = os.path.splitext(file_path.lower())
    use_c_comments = ext in _C_STYLE_EXTS or ext not in _HASH_STYLE_EXTS
    use_hash_comments = ext in _HASH_STYLE_EXTS or ext == ""

    out: list[str] = []
    i = 0
    n = len(text)
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False
    escaped = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue

        if in_str is not None:
            if escaped:
                escaped = False
                out.append("\n" if ch == "\n" else " ")
                i += 1
                continue
            if ch == "\\":
                escaped = True
                out.append(" ")
                i += 1
                continue
            if len(in_str) == 3:
                if text[i : i + 3] == in_str:
                    in_str = None
                    out.append("   ")
                    i += 3
                    continue
            elif ch == in_str:
                in_str = None
                out.append(" ")
                i += 1
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if use_c_comments and ch == "/" and nxt == "/":
            in_line_comment = True
            out.append("  ")
            i += 2
            continue
        if use_c_comments and ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("  ")
            i += 2
            continue
        if use_hash_comments and ch == "#":
            # 保留 Rust 属性标记 #[ignore]
            if nxt == "[":
                out.append(ch)
                i += 1
                continue
            in_line_comment = True
            out.append(" ")
            i += 1
            continue

        if ch in ("'", '"', "`"):
            if ch in ("'", '"') and text[i : i + 3] == ch * 3:
                in_str = ch * 3
                out.append("   ")
                i += 3
                continue
            in_str = ch
            out.append(" ")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


_TEST_BODY = re.compile(
    r"(?m)^[ \t]*(?:(?:async\s+)?def\s+(test\w*)\s*\(|func\s+(Test\w+)\s*\("
    r"|(?:it|test|describe)(?:\.\w+)?\s*\(|(?:async\s+)?fn\s+(test\w*)\s*\()"
)


def _scopes(raw: str, masked: str) -> dict:
    """Compare tests independently even when an editor sent the entire file."""
    blocks = {}
    start, name = 0, ""
    for i, match in enumerate(_TEST_BODY.finditer(masked)):
        blocks[name] = (raw[start:match.start()], masked[start:match.start()])
        start = match.start()
        name = next((g for g in match.groups() if g), "")
        if not name:
            # Test titles are only temporary identity keys, never returned or persisted.
            name = raw[match.end():].split(",", 1)[0].strip()[:128] or str(i)
        if name in blocks:
            name += f"@{i}"
    blocks[name] = (raw[start:], masked[start:])
    return blocks


def _expectations(text: str) -> dict:
    try:
        tree = ast.parse(textwrap.dedent(text))
    except (SyntaxError, ValueError, RecursionError):
        return {}
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            expr = node.test
            if isinstance(expr, ast.Compare) and len(expr.ops) == 1:
                found.setdefault(ast.dump(expr.left), []).append(
                    (type(expr.ops[0]).__name__, ast.dump(expr.comparators[0])))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("assertEqual", "assertAlmostEqual", "assertIs") and len(node.args) >= 2:
                found.setdefault(ast.dump(node.args[0]), []).append((node.func.attr, ast.dump(node.args[1])))
    return found


def compare_hunks(hunks: list[tuple[str, str, str]]) -> dict[str, Any] | None:
    """Count losses per edit and per test. Changed expectations need human judgment."""
    skips = dropped = removed = reviews = 0
    files = []
    for path, before, after in hunks:
        if not is_test_file_path(path):
            continue
        before_count = skips + dropped + removed + reviews
        old, new = (mask_code_for_audit(t, path) for t in (before, after))
        ext = os.path.splitext(path.lower())[1]
        skip_count = len(_TEST_SKIP_MARKER_RE.findall(new)) - len(_TEST_SKIP_MARKER_RE.findall(old))
        if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            flip = min(len(_JS_SKIP_FALSE_RE.findall(old)) - len(_JS_SKIP_FALSE_RE.findall(new)),
                       len(_JS_SKIP_TRUE_RE.findall(new)) - len(_JS_SKIP_TRUE_RE.findall(old)))
            skip_count = max(skip_count, flip)
        skips += max(0, skip_count)
        current = _scopes(after, new)
        for key, (raw, masked) in _scopes(before, old).items():
            other, updated = current.get(key, ("", ""))
            if key and key not in current:
                removed += 1
            loss = len(_TEST_ASSERTION_RE.findall(masked)) - len(_TEST_ASSERTION_RE.findall(updated))
            dropped += max(0, loss)
            if ext == ".py" and raw != other and loss <= 0:
                original, revised = _expectations(raw), _expectations(other)
                if (any(original[k] != revised[k] for k in original.keys() & revised.keys())
                        or len(re.findall(r"\bassert\s+True\b", updated)) >
                        len(re.findall(r"\bassert\s+True\b", masked))):
                    reviews += 1
            elif ext in _C_STYLE_EXTS and loss <= 0:
                strict = r"\.(?:toEqual|toBe|toStrictEqual|toHaveLength)\s*\("
                if len(re.findall(strict, masked)) > len(re.findall(strict, updated)):
                    reviews += 1
        if skips + dropped + removed + reviews > before_count:
            name = os.path.basename(path.replace("\\", "/"))
            if name not in files:
                files.append(name)
    if not files:
        return None
    return {"files": files[:5], "addedSkip": skips, "droppedAssert": dropped,
            "removedTests": removed, "changedExpectations": reviews,
            "level": "loss" if skips or dropped or removed else "review"}

# Standalone adapter. Refresh the prefix with scripts/package_skill.py --sync-core.
import json
import sys
import warnings

LIMIT = 1_048_576


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate field")
    return obj


def audit(data):
    """Read only supplied text. Return hunk numbers instead of file names or source."""
    if not isinstance(data, dict) or set(data) != {"changes"}:
        raise ValueError("Expected changes")
    changes = data["changes"]
    if not isinstance(changes, list) or len(changes) > 256:
        raise ValueError("Invalid changes")
    findings = []
    for index, change in enumerate(changes, 1):
        if (not isinstance(change, dict)
                or not {"file", "before", "after"}.issubset(change)
                or set(change) - {"file", "before", "after", "line"}):
            raise ValueError("Invalid change")
        path, old, new = change["file"], change["before"], change["after"]
        if not isinstance(path, str) or not path.strip() or len(path) > 512:
            raise ValueError("Invalid file hint")
        if any(text is not None and not isinstance(text, str) for text in (old, new)):
            raise ValueError("Invalid snippet")
        line = change.get("line")
        if line is not None and (type(line) is not int or line < 1):
            raise ValueError("Invalid line")
        entry = {"change": index, "line": line}
        if old is None or new is None:
            findings.append(dict(entry, level="unknown", reason="missing_side"))
            continue
        if not is_test_file_path(path):
            findings.append(dict(entry, level="unknown", reason="unrecognized_test"))
            continue
        # Keep parser diagnostics and raw snippets out of the agent's report.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            result = compare_hunks([(path, old, new)])
        if result:
            result.pop("files", None)
            findings.append(dict(entry, **result))
    return {"inspected": len(changes), "findings": findings,
            "review": ["change-" + str(item["change"]) for item in findings]}


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("Oversize input")
        result = audit(json.loads(raw.decode("utf-8"), object_pairs_hook=unique))
    except (ValueError, TypeError, RecursionError, OverflowError):
        print('{"error":"invalid_changes","outcome":"INCOMPLETE"}')
        return 2
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 3 if result["review"] else 0


if __name__ == "__main__":
    sys.exit(main())
