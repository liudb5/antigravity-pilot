"""AGY Pilot Hunk 级确定性反削弱断言检测器（零磁盘 I/O、纯 Python 标准库）。"""

from __future__ import annotations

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


def _extract_edit_hunks(tool_name: str, args: dict[str, Any]) -> list[tuple[str, str, str]]:
    """从增量编辑工具参数中统一提取 (file_path, before_text, after_text) 列表。"""
    hunks: list[tuple[str, str, str]] = []
    if tool_name == "apply_edits":
        if args.get("dryRun") is True:
            return []
        edits = args.get("edits")
        if not isinstance(edits, list):
            return []
        for edit in edits:
            if not isinstance(edit, dict):
                continue
            fpath = str(edit.get("path") or edit.get("Path") or "").strip()
            if not fpath:
                continue
            sub_hunks = edit.get("hunks") if isinstance(edit.get("hunks"), list) else [edit]
            for h in sub_hunks:
                if not isinstance(h, dict):
                    continue
                before = h.get("target") or h.get("Target") or h.get("old_text") or h.get("oldText") or h.get("find")
                after = h.get("replacement") or h.get("Replacement") or h.get("new_text") or h.get("newText") or h.get("replace")
                if isinstance(before, str) and isinstance(after, str) and before != after:
                    hunks.append((fpath, before, after))
        return hunks

    fpath = str(
        args.get("Path")
        or args.get("path")
        or args.get("TargetFile")
        or args.get("targetFile")
        or args.get("AbsolutePath")
        or ""
    ).strip()
    if not fpath:
        return []

    chunks: list[Any] = []
    if isinstance(args.get("Edits"), list):
        chunks = args["Edits"]
    elif isinstance(args.get("ReplacementChunks"), list):
        chunks = args["ReplacementChunks"]
    elif isinstance(args.get("replacementChunks"), list):
        chunks = args["replacementChunks"]
    else:
        chunks = [args]

    for ch in chunks:
        if not isinstance(ch, dict):
            continue
        before = ch.get("Target") or ch.get("target") or ch.get("TargetContent") or ch.get("targetContent")
        after = ch.get("Replacement") or ch.get("replacement") or ch.get("ReplacementContent") or ch.get("replacementContent")
        if isinstance(before, str) and isinstance(after, str) and before != after:
            hunks.append((fpath, before, after))
    return hunks


def detect_test_assertion_weakening(tool_name: str, args: dict[str, Any] | None) -> dict[str, Any] | None:
    """检测增量编辑工具对测试文件是否引入了净增 skip 标记或净减少断言数量。"""
    if not isinstance(args, dict):
        return None
    if tool_name in ("write_file", "write_to_file"):
        return None

    per_file: dict[str, dict[str, int]] = {}
    for fpath, before, after in _extract_edit_hunks(tool_name, args):
        if not is_test_file_path(fpath):
            continue
        masked_before = mask_code_for_audit(before, fpath)
        masked_after = mask_code_for_audit(after, fpath)

        old_skips = len(_TEST_SKIP_MARKER_RE.findall(masked_before))
        new_skips = len(_TEST_SKIP_MARKER_RE.findall(masked_after))

        # 捕获 JS/TS 中紧凑 Hunk 的 `skip: false` -> `skip: true` 翻转
        _, ext = os.path.splitext(fpath.lower())
        if ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            bf = len(_JS_SKIP_FALSE_RE.findall(masked_before))
            af = len(_JS_SKIP_FALSE_RE.findall(masked_after))
            bt = len(_JS_SKIP_TRUE_RE.findall(masked_before))
            at = len(_JS_SKIP_TRUE_RE.findall(masked_after))
            flipped = min(max(0, bf - af), max(0, at - bt))
            if flipped > max(0, new_skips - old_skips):
                new_skips = old_skips + flipped

        old_asserts = len(_TEST_ASSERTION_RE.findall(masked_before))
        new_asserts = len(_TEST_ASSERTION_RE.findall(masked_after))

        st = per_file.setdefault(fpath, {"old_skips": 0, "new_skips": 0, "old_asserts": 0, "new_asserts": 0})
        st["old_skips"] += old_skips
        st["new_skips"] += new_skips
        st["old_asserts"] += old_asserts
        st["new_asserts"] += new_asserts

    added_skip = 0
    dropped_assert = 0
    flagged_files: list[str] = []
    for fpath, st in per_file.items():
        s_delta = max(0, st["new_skips"] - st["old_skips"])
        a_delta = max(0, st["old_asserts"] - st["new_asserts"]) if st["old_asserts"] > 0 else 0
        if s_delta > 0 or a_delta > 0:
            added_skip += s_delta
            dropped_assert += a_delta
            flagged_files.append(os.path.basename(fpath.replace("\\", "/")) or fpath)

    if added_skip == 0 and dropped_assert == 0:
        return None
    return {
        "files": flagged_files[:5],
        "addedSkip": added_skip,
        "droppedAssert": dropped_assert,
    }
