"""AGY Pilot 会话可读元信息只读富化模块（100% 离线零外联、不落盘原始对话）。

功能：
1. 纯内存按文件 mtime/size 缓存只读扫描本地 transcript.jsonl 头部，提取脱敏后的首条用户诉求摘要；
2. 为历史老会话自动回填脱敏项目短名（优先使用 scopeAnchor 祖先指纹精确还原，再按已编辑文件与头部路径推断）。
"""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path
from typing import Any, Sequence

from core.redaction import fingerprint, redact, safe_path, safe_project_label, safe_project_name
from hooks.results import _norm_abs_dir, _project_name_from_dir
from hooks.state import sanitize_conv_id
from hooks.transcript_tail import HEAD_READ_BYTES, is_host_idle_notice, read_transcript_head

_MAX_META_CACHE = 256
_MAX_HEAD_RECORDS = 30
_TITLE_MAX_LEN = 56
_TITLE_FULL_MAX_LEN = 160

_USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
_TAG_BLOCK_RE = re.compile(r"<([A-Z][A-Z0-9_]*)>.*?</\1>", re.DOTALL)
_TAG_STRAY_RE = re.compile(r"</?[A-Z][A-Z0-9_]*\b[^>]*>")
_SECRET_RE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._\-]{12,}|sk-[A-Za-z0-9_\-]{16,}|AIza[0-9A-Za-z_\-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:api[_-]?key|token|secret|password)\s*[:=]\s*\S+)"
)
_LEADING_MD_RE = re.compile(r"^(?:[>#*\-]+\s+)+")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")

# 向上推断仓库根时的常见项目标记文件/目录
_PROJECT_MARKERS: tuple[str, ...] = (
    ".git",
    "plugin.json",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "Makefile",
)
# 当文件已不在磁盘时，尽量跳过常见的项目内子目录名以取到更贴近项目根的目录名
_GENERIC_SUBDIRS: frozenset[str] = frozenset({
    "src", "lib", "libs", "core", "hooks", "mcp", "ui", "ui-src", "app", "pkg", "cmd",
    "internal", "tests", "test", "spec", "docs", "scripts", "bin", "config", "configs",
    "assets", "public", "dist", "build", "workspace", "workspaces", "tmp", "scratch",
    ".agents", ".github", ".vscode", ".gemini",
})
_TOOL_FILE_KEYS: tuple[str, ...] = (
    "Path", "path", "TargetFile", "target_file", "AbsolutePath", "file_path",
)
_TOOL_DIR_KEYS: tuple[str, ...] = (
    "DirectoryPath", "SearchPath", "Cwd", "cwd", "WorkingDirectory",
)
_INTERNAL_PATH_SEGMENTS: tuple[str, ...] = (
    "/.gemini/antigravity/",
    "/.gemini/antigravity-cli/",
    "/.gemini/antigravity-ide/",
    "/.system_generated/",
)


def default_brain_sources() -> tuple[tuple[str, Path], ...]:
    """动态解析多端 Antigravity 本地 brain 目录（便于单测通过 HOME 隔离）。"""
    gemini_dir = Path.home() / ".gemini"
    return (
        ("App", gemini_dir / "antigravity" / "brain"),
        ("CLI", gemini_dir / "antigravity-cli" / "brain"),
        ("IDE", gemini_dir / "antigravity-ide" / "brain"),
    )


def _is_abs(raw: str) -> bool:
    return os.path.isabs(raw) or bool(_WIN_ABS_RE.match(raw))


def _is_internal_host_path(norm_path: str) -> bool:
    lowered = norm_path.replace("\\", "/").lower()
    return any(seg in lowered for seg in _INTERNAL_PATH_SEGMENTS)


def _redact_user_title(raw_content: str) -> tuple[str, str]:
    """从 USER_INPUT 文本提取脱敏后的单行对话标题与悬停完整摘要。"""
    if not raw_content:
        return "", ""
    match = _USER_REQ_RE.search(raw_content)
    core = match.group(1) if match else raw_content
    core = _TAG_BLOCK_RE.sub(" ", core)
    core = _TAG_STRAY_RE.sub(" ", core)
    core = core.strip()
    if not core:
        return "", ""
    # 逐行剥离首部 Markdown 引用/标题前缀，再压缩成单行
    lines = [_LEADING_MD_RE.sub("", line.strip()) for line in core.splitlines() if line.strip()]
    joined = " ".join(line for line in lines if line)
    cleaned = redact(_SECRET_RE.sub("[已隐藏]", joined))
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return "", ""
    full = cleaned[: _TITLE_FULL_MAX_LEN - 1] + "…" if len(cleaned) > _TITLE_FULL_MAX_LEN else cleaned
    short = cleaned[: _TITLE_MAX_LEN - 1] + "…" if len(cleaned) > _TITLE_MAX_LEN else cleaned
    return short, full


def _ancestor_dirs(raw_path: str, *, assume_dir: bool = False) -> list[str]:
    """返回绝对路径的规范化祖先目录列表（同时兼顾未解析软链与 realpath 形式，用于指纹匹配）。"""
    cleaned = str(raw_path or "").strip()
    if not cleaned or not _is_abs(cleaned):
        return []
    candidates: list[str] = []
    seen: set[str] = set()

    def _collect(start: str) -> None:
        norm = start.replace("\\", "/")
        norm = posixpath.normpath(norm)
        if norm.startswith("//"):
            norm = re.sub(r"^/+", "/", norm)
        cur = norm if assume_dir else posixpath.dirname(norm)
        for _ in range(12):
            if not cur or cur in (".", "/"):
                break
            if len(cur) <= 3 and cur.endswith((":", ":/")):
                break
            if cur not in seen:
                seen.add(cur)
                candidates.append(cur)
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent

    _collect(cleaned)
    real_norm = _norm_abs_dir(cleaned)
    if real_norm:
        _collect(real_norm)
    return candidates


def _match_anchor_in_paths(anchor: str, paths: Sequence[str], *, assume_dir: bool = False) -> str:
    """利用 scopeAnchor 单向指纹，从路径的各层祖先目录中精确还原工作区项目基名。"""
    if not anchor:
        return ""
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            continue
        if not safe_path(raw):
            continue
        for anc in _ancestor_dirs(raw, assume_dir=assume_dir):
            if fingerprint(anc) == anchor:
                name = _project_name_from_dir(anc)
                if name:
                    return name
    return ""


def _infer_single_project_from_path(raw_path: str, *, assume_dir: bool = False) -> str:
    """从单条绝对路径推断项目基名（优先本地项目标记目录，否则跳过泛用子目录取安全基名）。"""
    if not isinstance(raw_path, str) or not raw_path.strip() or not _is_abs(raw_path):
        return ""
    if not safe_path(raw_path) or _is_internal_host_path(raw_path):
        return ""
    norm = raw_path.replace("\\", "/")
    norm = posixpath.normpath(norm)
    start_dir = norm if assume_dir else posixpath.dirname(norm)
    if not start_dir or start_dir in (".", "/"):
        return ""

    try:
        home_norm = _norm_abs_dir(str(Path.home()))
    except OSError:
        home_norm = ""

    # 1. 若路径本地存在，自动识别文件或目录并向上有限层查找项目根（.git 严格优先于子包 package.json 等标记）
    try:
        raw_p = Path(norm)
        if raw_p.exists():
            cur = raw_p.resolve() if (assume_dir or raw_p.is_dir()) else raw_p.resolve().parent
            home_p = Path(home_norm) if home_norm else None
            fallback_marker_name = ""
            for _ in range(10):
                if cur == cur.parent or (home_p is not None and cur == home_p):
                    break
                if (cur / ".git").exists():
                    name = safe_project_name(cur.name)
                    if name:
                        return name
                if not fallback_marker_name:
                    for marker in _PROJECT_MARKERS[1:]:
                        if (cur / marker).exists():
                            cand = safe_project_name(cur.name)
                            if cand:
                                fallback_marker_name = cand
                                break
                cur = cur.parent
            if fallback_marker_name:
                return fallback_marker_name
    except OSError:
        pass

    # 2. 路径不在本地或无显式项目标记：按目录段回退，优先避开主目录前的常见工作根（如 WorkSpace/GitDesktop）
    parts = [p for p in start_dir.strip("/").split("/") if p]
    if not parts:
        return ""
    # 剥离用户主目录前缀（/Users/<user>/... 或 /home/<user>/...）
    if home_norm:
        home_parts = [p for p in home_norm.strip("/").split("/") if p]
        if len(parts) > len(home_parts) and parts[: len(home_parts)] == home_parts:
            rel_parts = parts[len(home_parts) :]
            # 若位于 WorkSpace / Projects / GitDesktop / repos 等二级容器目录下，优先取其直接子目录
            container_names = frozenset({
                "workspace", "workspaces", "projects", "project", "repos", "repo",
                "code", "dev", "src", "git", "gitdesktop", "github", "work", "desktop", "documents",
            })
            idx = 0
            while idx < len(rel_parts) - 1 and rel_parts[idx].lower() in container_names:
                idx += 1
            cand = safe_project_name(rel_parts[idx])
            if cand:
                return cand
    # 通用兜底：从最深目录向上跳过常见代码子目录名
    for seg in reversed(parts):
        if seg.lower() in _GENERIC_SUBDIRS:
            continue
        cand = safe_project_name(seg)
        if cand:
            return cand
    return ""


def _infer_project_from_paths(paths: Sequence[str], *, assume_dir: bool = False) -> str:
    """从一组安全路径推断项目标签（多项目合并为 'projA +N'）。"""
    names: list[str] = []
    seen: set[str] = set()
    for p in paths:
        name = _infer_single_project_from_path(p, assume_dir=assume_dir)
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    if not names:
        return ""
    label = names[0] if len(names) == 1 else f"{names[0]} +{len(names) - 1}"
    return safe_project_label(label)


def _extract_edited_preview(session: dict[str, Any], limit: int = 2) -> list[str]:
    """提取最多 N 个已修改文件的安全基名（供无对话摘要时的降级可读提示）。"""
    raw_files = session.get("sessionEditedFiles") or session.get("editedSourceFiles") or []
    result: list[str] = []
    seen: set[str] = set()
    for raw in raw_files:
        if not isinstance(raw, str) or not raw.strip() or not safe_path(raw):
            continue
        base = posixpath.basename(raw.replace("\\", "/").rstrip("/"))
        if not base or not safe_path(base) or base in seen:
            continue
        seen.add(base)
        result.append(base[:40])
        if len(result) >= limit:
            break
    return result


def _locate_transcript(
    conv_id: str, sources: Sequence[tuple[str, Path]]
) -> tuple[str, Path] | None:
    """安全定位指定会话的本地 transcript.jsonl（禁止任何路径穿越）。"""
    if not conv_id or conv_id != sanitize_conv_id(conv_id) or "/" in conv_id or "\\" in conv_id or ".." in conv_id:
        return None
    for surface, root in sources:
        tp = Path(root) / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
        try:
            if tp.is_file():
                return surface, tp
        except OSError:
            continue
    return None


def _read_transcript_meta(
    conv_id: str,
    sources: Sequence[tuple[str, Path]],
    cache: dict[str, tuple[str, int, int, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """只读读取 transcript.jsonl 头部，提取脱敏首句摘要与候选目录线索（带进程内缓存）。"""
    empty: dict[str, Any] = {
        "title": "",
        "titleFull": "",
        "surface": "",
        "isSubagent": False,
        "candidateFiles": [],
        "candidateDirs": [],
    }
    located = _locate_transcript(conv_id, sources)
    if located is None:
        return empty
    surface, tp = located
    try:
        st = tp.stat()
        sig = (str(tp), st.st_mtime_ns, st.st_size)
    except OSError:
        return empty

    if cache is not None:
        cached = cache.get(conv_id)
        if cached is not None and cached[:3] == sig:
            return cached[3]

    records = read_transcript_head(tp, max_bytes=HEAD_READ_BYTES, max_records=_MAX_HEAD_RECORDS)
    title = ""
    title_full = ""
    fallback_media_title = ""
    saw_user_input = False
    saw_planner = False
    candidate_files: list[str] = []
    candidate_dirs: list[str] = []

    for rec in records:
        rec_type = str(rec.get("type") or "")
        if rec_type == "USER_INPUT":
            content = str(rec.get("content") or "")
            if is_host_idle_notice(content):
                continue
            saw_user_input = True
            if not title:
                short, full = _redact_user_title(content)
                if short:
                    title, title_full = short, full
                elif not fallback_media_title and rec.get("media"):
                    fallback_media_title = "[图片对话]"
        elif rec_type == "PLANNER_RESPONSE":
            saw_planner = True
            if len(candidate_files) + len(candidate_dirs) < 8:
                tool_calls = rec.get("tool_calls")
                if isinstance(tool_calls, list):
                    for tc in tool_calls:
                        if not isinstance(tc, dict):
                            continue
                        args = tc.get("args")
                        if not isinstance(args, dict):
                            continue
                        for key in _TOOL_DIR_KEYS:
                            val = args.get(key)
                            if isinstance(val, str) and _is_abs(val) and not _is_internal_host_path(val):
                                if safe_path(val):
                                    candidate_dirs.append(val)
                                    if len(candidate_files) + len(candidate_dirs) >= 8:
                                        break
                        if len(candidate_files) + len(candidate_dirs) >= 8:
                            break
                        for key in _TOOL_FILE_KEYS:
                            val = args.get(key)
                            if isinstance(val, str) and _is_abs(val) and not _is_internal_host_path(val):
                                if safe_path(val):
                                    candidate_files.append(val)
                                    if len(candidate_files) + len(candidate_dirs) >= 8:
                                        break
                        if len(candidate_files) + len(candidate_dirs) >= 8:
                            break
        if title and (len(candidate_files) + len(candidate_dirs)) >= 3:
            break

    if not title and fallback_media_title:
        title = fallback_media_title
        title_full = fallback_media_title

    meta = {
        "title": title,
        "titleFull": title_full,
        "surface": surface,
        "isSubagent": bool(saw_planner and not saw_user_input),
        "candidateFiles": candidate_files,
        "candidateDirs": candidate_dirs,
    }
    if cache is not None:
        if len(cache) >= _MAX_META_CACHE:
            for old_key in list(cache.keys())[: _MAX_META_CACHE // 2]:
                cache.pop(old_key, None)
        cache[conv_id] = (sig[0], sig[1], sig[2], meta)
    return meta


def resolve_sessions_meta(
    all_sessions: Sequence[dict[str, Any]],
    display_sessions: Sequence[dict[str, Any]],
    *,
    brain_sources: Sequence[tuple[str, Path]] | None = None,
    cache: dict[str, tuple[str, int, int, dict[str, Any]]] | None = None,
) -> dict[str, dict[str, Any]]:
    """批量富化面板会话列表的脱敏项目名与对话摘要（纯只读，绝不回写磁盘）。"""
    sources = default_brain_sources() if brain_sources is None else brain_sources

    # Pass 1: 聚合全量会话的 scopeAnchor -> projectName 映射（含从已编辑文件祖先指纹精确还原）
    anchor_to_project: dict[str, str] = {}
    for sess in all_sessions:
        anchor = str(sess.get("scopeAnchor") or "")
        if not anchor or anchor in anchor_to_project:
            continue
        persisted = safe_project_label(str(sess.get("projectName") or ""))
        if persisted:
            anchor_to_project[anchor] = persisted
            continue
        edited = list(sess.get("sessionEditedFiles") or []) + list(sess.get("editedSourceFiles") or [])
        matched = _match_anchor_in_paths(anchor, edited, assume_dir=False)
        if matched:
            anchor_to_project[anchor] = matched

    # Pass 2: 读取展示会话的 transcript 头部（同时尝试用头部路径补齐尚未解析的 scopeAnchor）
    tx_by_id: dict[str, dict[str, Any]] = {}
    for sess in display_sessions:
        cid = str(sess.get("conversationId") or "")
        tx = _read_transcript_meta(cid, sources, cache)
        tx_by_id[cid] = tx
        anchor = str(sess.get("scopeAnchor") or "")
        if anchor and anchor not in anchor_to_project:
            matched = ""
            if tx["candidateDirs"]:
                matched = _match_anchor_in_paths(anchor, tx["candidateDirs"], assume_dir=True)
            if not matched and tx["candidateFiles"]:
                matched = _match_anchor_in_paths(anchor, tx["candidateFiles"], assume_dir=False)
            if matched:
                anchor_to_project[anchor] = matched

    # Pass 3: 生成对外展示的安全元信息（不含任何原始绝对路径）
    result: dict[str, dict[str, Any]] = {}
    for sess in display_sessions:
        cid = str(sess.get("conversationId") or "")
        anchor = str(sess.get("scopeAnchor") or "")
        tx = tx_by_id.get(cid) or {}
        edited = list(sess.get("sessionEditedFiles") or []) + list(sess.get("editedSourceFiles") or [])

        project_name = (
            safe_project_label(str(sess.get("projectName") or ""))
            or (anchor_to_project.get(anchor, "") if anchor else "")
            or _infer_project_from_paths(edited, assume_dir=False)
            or _infer_project_from_paths(tx.get("candidateDirs") or [], assume_dir=True)
            or _infer_project_from_paths(tx.get("candidateFiles") or [], assume_dir=False)
        )
        title = str(tx.get("title") or "")
        title_full = str(tx.get("titleFull") or "")
        if not title and tx.get("isSubagent"):
            title = "子 Agent 会话"
            title_full = "后台 / 子 Agent 会话"

        result[cid] = {
            "projectName": project_name,
            "title": title,
            "titleFull": title_full,
            "surface": str(tx.get("surface") or ""),
            "editedPreview": _extract_edited_preview(sess, limit=2),
        }
    return result
