"""AGY Pilot 本地工作树内容摘要模块（纯标准库 + 本地 git CLI，零外联）。

只保存脱敏单向摘要、范围指纹、原因码与数值统计，绝不保存任何源文件正文或完整绝对路径。
Git 仓库覆盖受关注文件的最终生效工作区内容（索引 ls-files + 工作区/未跟踪变更 status --porcelain=v1 + 声明输入），
使仅更新提交/暂存元数据而不改写任何文件内容的 git add / git commit 不误使已验证快照失效；
非 Git 目录仅核对调用方明确声明的普通文件。
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from pathlib import Path
from typing import Any, Iterable

from core.redaction import fingerprint

DEFAULT_MAX_FILES = 20000
DEFAULT_MAX_DIRTY_FILES = 500
DEFAULT_MAX_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_MS = 1500
_MAX_MANIFEST_BYTES = 512 * 1024
_READ_CHUNK = 65536
_HASH_OBJECT_BATCH_MAX_FILES = 64
_HASH_OBJECT_BATCH_MAX_CHARS = 8192
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = str(os.environ.get(name, "")).strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(minimum, val)


def compact_snapshot(snap: dict[str, Any] | None) -> dict[str, Any]:
    """提取可安全落盘的最小脱敏摘要字段（仅含指纹、状态、原因码与时间戳）。"""
    if not isinstance(snap, dict):
        return {}
    status = str(snap.get("status") or "")
    if status not in ("ok", "truncated", "unreadable", "unstable"):
        return {}
    out: dict[str, Any] = {"status": status}
    kind = str(snap.get("kind") or "")
    if kind in ("git", "files"):
        out["kind"] = kind
    scope_id = str(snap.get("scopeId") or "")
    if scope_id:
        out["scopeId"] = scope_id[:32]
    digest = str(snap.get("digest") or "")
    if digest and status == "ok":
        out["digest"] = digest[:64]
    reason = str(snap.get("reason") or "")
    if reason:
        out["reason"] = reason[:48]
    checked_at = snap.get("checkedAt")
    if type(checked_at) is int and checked_at >= 0:
        out["checkedAt"] = checked_at
    max_ms = snap.get("maxMs")
    if type(max_ms) is int and max_ms > 0:
        out["maxMs"] = max_ms
    for cnt_key in ("accessErrors", "concurrentChanges"):
        cnt_val = snap.get(cnt_key)
        if type(cnt_val) is int and cnt_val >= 0:
            out[cnt_key] = cnt_val
    trunc_reason = str(snap.get("truncatedReason") or "")
    if trunc_reason:
        out["truncatedReason"] = trunc_reason[:48]
    elif status == "truncated" and reason:
        out["truncatedReason"] = reason[:48]
    return out


def _result(
    status: str,
    *,
    kind: str = "none",
    scope_id: str = "",
    digest: str = "",
    reason: str = "",
    file_count: int = 0,
    total_bytes: int = 0,
    started_mono: float = 0.0,
    max_ms: int = DEFAULT_MAX_MS,
    access_errors: int = 0,
    concurrent_changes: int = 0,
) -> dict[str, Any]:
    elapsed_ms = int((time.monotonic() - started_mono) * 1000) if started_mono else 0
    safe_reason = reason[:48]
    return {
        "status": status,
        "kind": kind,
        "scopeId": scope_id[:32],
        "digest": digest[:64] if status == "ok" else "",
        "reason": safe_reason,
        "truncatedReason": safe_reason if status == "truncated" else "",
        "checkedAt": int(time.time()),
        "fileCount": max(0, int(file_count)),
        "totalBytes": max(0, int(total_bytes)),
        "elapsedMs": max(0, elapsed_ms),
        "maxMs": max(1, int(max_ms)),
        "accessErrors": max(0, int(access_errors)),
        "concurrentChanges": max(0, int(concurrent_changes)),
    }


def _resolve_dir(raw: str | Path | None) -> Path | None:
    if not raw:
        return None
    text = str(raw).strip()
    if not text or "\x00" in text:
        return None
    try:
        p = Path(text).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    try:
        return p if p.is_dir() else None
    except OSError:
        return None


def _has_git_marker(start_dir: Path) -> bool:
    """纯 stat 向上查找 .git 标记（若显式设置了 GIT_DIR 则视为可能存在），避免非 Git 目录 fork git。"""
    if os.environ.get("GIT_DIR"):
        return True
    cur = start_dir
    for _ in range(64):
        try:
            if (cur / ".git").exists():
                return True
        except OSError:
            return False
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def _is_excluded(abs_path: Path, excluded: list[Path]) -> bool:
    for ex in excluded:
        if abs_path == ex or ex in abs_path.parents:
            return True
    return False


def _resolve_regular_file_no_symlink(raw: str | Path | None) -> Path | None:
    """严格解析普通正则单文件路径，拒绝符号链接、目录及不存在路径。"""
    if not raw:
        return None
    text = str(raw).strip()
    if not text or "\x00" in text:
        return None
    try:
        p = Path(text).expanduser()
        lst = os.lstat(p)
        if not stat.S_ISREG(lst.st_mode):
            return None
        resolved = p.resolve(strict=True)
        rst = os.stat(resolved)
        if (lst.st_dev, lst.st_ino) != (rst.st_dev, rst.st_ino):
            return None
        return resolved
    except (OSError, RuntimeError, ValueError):
        return None


def _has_symlink_component_under(root: Path, rel_posix: str) -> bool:
    """检查从仓库根到相对路径的每一级组件是否包含符号链接。"""
    cur = root
    for part in Path(rel_posix).parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
    return False


def _load_manifest_declared_inputs(
    repo_root: Path,
) -> tuple[bool, frozenset[str], frozenset[Path], bool]:
    """按需只读检查仓库内 .agents/pilot-checks.json 的 files 交付输入清单。

    返回 (确认成功, 仓库内规范相对路径集, 仓库内绝对路径集, 是否包含越界/敏感等不可核验声明)。
    若清单不存在则返回 (True, 空, 空, False)；若 .agents 或清单为符号链接、过大、损坏、
    无法读取或 files 结构异常等无法确认情形，一律返回 (False, 空, 空, False) 由调用方保守处理。
    """
    agents_dir = repo_root / ".agents"
    try:
        if not os.path.lexists(agents_dir):
            return True, frozenset(), frozenset(), False
        agents_st = os.lstat(agents_dir)
        if stat.S_ISLNK(agents_st.st_mode):
            return False, frozenset(), frozenset(), False
        if not stat.S_ISDIR(agents_st.st_mode):
            return True, frozenset(), frozenset(), False
        manifest_path = agents_dir / "pilot-checks.json"
        if not os.path.lexists(manifest_path):
            return True, frozenset(), frozenset(), False
        lst = os.lstat(manifest_path)
        if not stat.S_ISREG(lst.st_mode):
            return False, frozenset(), frozenset(), False
        if lst.st_size > _MAX_MANIFEST_BYTES:
            return False, frozenset(), frozenset(), False
        resolved = manifest_path.resolve(strict=True)
        rst = os.stat(resolved)
        if (lst.st_dev, lst.st_ino) != (rst.st_dev, rst.st_ino):
            return False, frozenset(), frozenset(), False
        resolved.relative_to(repo_root)
        raw_bytes = resolved.read_bytes()
    except (OSError, RuntimeError, ValueError):
        return False, frozenset(), frozenset(), False

    if len(raw_bytes) > _MAX_MANIFEST_BYTES:
        return False, frozenset(), frozenset(), False
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, frozenset(), frozenset(), False
    if not isinstance(data, dict):
        return False, frozenset(), frozenset(), False
    if "files" not in data:
        return True, frozenset(), frozenset(), False
    raw_files = data.get("files")
    if not isinstance(raw_files, list) or len(raw_files) > DEFAULT_MAX_FILES:
        return False, frozenset(), frozenset(), False

    from hooks.guards import is_sensitive_path  # noqa: PLC0415

    rels: set[str] = set()
    abs_set: set[Path] = set()
    invalid_declared = False
    for item in raw_files:
        if not isinstance(item, str) or not item.strip() or "\x00" in item:
            return False, frozenset(), frozenset(), False
        text = item.strip().replace("\\", "/")
        try:
            p = Path(text)
            lexical_p = p if p.is_absolute() else (repo_root / p)
            abs_p = lexical_p.resolve(strict=False)
            rel_norm = abs_p.relative_to(repo_root).as_posix()
        except (OSError, RuntimeError, ValueError):
            invalid_declared = True
            continue
        if not rel_norm or rel_norm == ".":
            invalid_declared = True
            continue
        if _has_symlink_component_under(repo_root, rel_norm):
            invalid_declared = True
            continue
        if is_sensitive_path(rel_norm, {}):
            invalid_declared = True
            continue
        abs_set.add(abs_p)
        rels.add(rel_norm)
    return True, frozenset(rels), frozenset(abs_set), invalid_declared


def _hash_file_stable(
    hasher: "hashlib._Hash",
    abs_path: Path,
    remaining_bytes: int,
    deadline: float,
) -> tuple[bool, int, str]:
    """稳定读取单个文件内容并更新 hasher；读前后核对 stat 防止并发写产生撕裂快照。"""
    try:
        st1 = os.lstat(abs_path)
    except FileNotFoundError:
        hasher.update(b"D\0")
        return True, 0, ""
    except OSError:
        return False, 0, "io_error"

    if os.path.islink(abs_path):
        try:
            target = os.readlink(abs_path)
        except OSError:
            return False, 0, "io_error"
        hasher.update(b"L\0")
        hasher.update(target.encode("utf-8", "surrogateescape"))
        hasher.update(b"\0")
        return True, 0, ""

    if not os.path.isfile(abs_path):
        hasher.update(b"O\0")
        return True, 0, ""

    if st1.st_size > remaining_bytes:
        return False, 0, "byte_limit"

    read_bytes = 0
    try:
        with open(abs_path, "rb") as fh:
            hasher.update(b"F\0")
            while True:
                if time.monotonic() > deadline:
                    return False, read_bytes, "time_limit"
                chunk = fh.read(_READ_CHUNK)
                if not chunk:
                    break
                read_bytes += len(chunk)
                if read_bytes > remaining_bytes:
                    return False, read_bytes, "byte_limit"
                hasher.update(chunk)
            hasher.update(b"\0")
    except FileNotFoundError:
        return False, read_bytes, "concurrent_change"
    except OSError:
        return False, read_bytes, "io_error"

    try:
        st2 = os.lstat(abs_path)
    except OSError:
        return False, read_bytes, "concurrent_change"
    if (st1.st_mtime_ns, st1.st_size, st1.st_ino) != (st2.st_mtime_ns, st2.st_size, st2.st_ino):
        return False, read_bytes, "concurrent_change"
    return True, read_bytes, ""


class _GitBlobStreamAdapter:
    """将 _hash_file_stable 的流式更新无拷贝适配为 Git blob 哈希，兼容既有单测对 _hash_file_stable 的桩注入。"""

    def __init__(self, obj_algo: str, expected_size: int) -> None:
        self.obj_algo = obj_algo
        self.expected_size = expected_size
        self.kind = ""
        self.has_cr = False
        self._blob_h = hashlib.new(obj_algo)
        self._blob_h.update(f"blob {expected_size}\0".encode("ascii"))
        self._pending: bytes | None = None
        self._link_chunks: list[bytes] = []

    def update(self, data: bytes) -> None:
        if not self.kind:
            if data == b"F\0":
                self.kind = "F"
            elif data == b"L\0":
                self.kind = "L"
            elif data == b"D\0":
                self.kind = "D"
            elif data == b"O\0":
                self.kind = "O"
            return
        if self.kind == "F":
            if self._pending is not None:
                if not self.has_cr and b"\r" in self._pending:
                    self.has_cr = True
                self._blob_h.update(self._pending)
            self._pending = data
        elif self.kind == "L":
            self._link_chunks.append(data)

    def digest_hex(self) -> str:
        if self.kind == "F":
            # _hash_file_stable 末次调用固定写入结束分隔符 b"\0"，此处丢弃该分隔符
            if self._pending is not None and self._pending != b"\0":
                if not self.has_cr and b"\r" in self._pending:
                    self.has_cr = True
                self._blob_h.update(self._pending)
            return self._blob_h.hexdigest()
        if self.kind == "L":
            chunks = self._link_chunks
            if chunks and chunks[-1] == b"\0":
                chunks = chunks[:-1]
            target = b"".join(chunks)
            lh = hashlib.new(self.obj_algo)
            lh.update(f"blob {len(target)}\0".encode("ascii"))
            lh.update(target)
            return lh.hexdigest()
        return ""


def _hash_git_blob_stable(
    abs_path: Path,
    remaining_bytes: int,
    deadline: float,
    *,
    obj_algo: str = "sha1",
    fallback_mode: str = "100644",
    meta_out: dict[str, Any] | None = None,
) -> tuple[bool, str, str, int, str]:
    """按 Git blob 对象算法稳定哈希单个工作区文件，复用 _hash_file_stable 完成并发撕裂读校验。

    返回 (成功, git模式或状态码('D'/'O'), blob十六进制摘要, 已读字节数, 错误原因)。
    """
    expected_size = 0
    file_mode = fallback_mode
    is_reg = False
    pre_sig: tuple[int, int, int] | None = None
    try:
        st_pre = os.lstat(abs_path)
        if stat.S_ISREG(st_pre.st_mode):
            is_reg = True
            expected_size = st_pre.st_size
            pre_sig = (st_pre.st_mtime_ns, st_pre.st_size, st_pre.st_ino)
            file_mode = (
                fallback_mode
                if os.name == "nt"
                else ("100755" if (st_pre.st_mode & 0o100) else "100644")
            )
    except FileNotFoundError:
        pass
    except OSError:
        return False, "", "", 0, "io_error"

    adapter = _GitBlobStreamAdapter(obj_algo, expected_size)
    ok_f, nread, f_err = _hash_file_stable(adapter, abs_path, remaining_bytes, deadline)
    if not ok_f:
        return False, "", "", nread, f_err
    if adapter.kind == "D":
        return True, "D", "", nread, ""
    if adapter.kind == "L":
        return True, "120000", adapter.digest_hex(), nread, ""
    if adapter.kind == "O":
        return True, "O", "", nread, ""
    if adapter.kind == "F":
        if not is_reg or nread != expected_size:
            return False, "", "", nread, "concurrent_change"
        digest_hex = adapter.digest_hex()
        if meta_out is not None and pre_sig is not None:
            meta_out["hasCr"] = adapter.has_cr
            meta_out["statSig"] = pre_sig
        return True, file_mode, digest_hex, nread, ""
    return True, "O", "", nread, ""


def _normalize_git_blobs_batch(
    repo_root: Path,
    items: list[tuple[str, tuple[int, int, int]]],
    *,
    expected_hex_len: int | None,
    deadline: float,
) -> tuple[bool, dict[str, str], str]:
    """批量调用纯只读 git hash-object 对齐 core.autocrlf / .gitattributes 规范化后的 blob OID。

    仅接受已经通过 _hash_git_blob_stable 字节预算、路径越界与普通文件核验的相对路径；
    执行前后复核 lstat 签名，若期间发生并发修改或删除则按 concurrent_change 返回 unstable。
    """
    normalized: dict[str, str] = {}
    batches: list[list[tuple[str, tuple[int, int, int]]]] = []
    cur_batch: list[tuple[str, tuple[int, int, int]]] = []
    cur_chars = 0
    for rel, sig in items:
        add_chars = len(rel) + 1
        if cur_batch and (
            len(cur_batch) >= _HASH_OBJECT_BATCH_MAX_FILES
            or cur_chars + add_chars > _HASH_OBJECT_BATCH_MAX_CHARS
        ):
            batches.append(cur_batch)
            cur_batch = []
            cur_chars = 0
        cur_batch.append((rel, sig))
        cur_chars += add_chars
    if cur_batch:
        batches.append(cur_batch)

    def _has_stat_changed(batch: list[tuple[str, tuple[int, int, int]]]) -> bool:
        for rel, sig in batch:
            try:
                st_now = os.lstat(repo_root / rel)
            except OSError:
                return True
            if not stat.S_ISREG(st_now.st_mode):
                return True
            if (st_now.st_mtime_ns, st_now.st_size, st_now.st_ino) != sig:
                return True
        return False

    for batch in batches:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False, {}, "time_limit"
        rels = [rel for rel, _ in batch]
        ok_ho, ho_out, ho_err = _run_git(repo_root, ["hash-object", "--", *rels], rem)
        if not ok_ho:
            if ho_err == "time_limit":
                return False, {}, "time_limit"
            if _has_stat_changed(batch):
                return False, {}, "concurrent_change"
            return False, {}, ho_err or "git_error"
        if _has_stat_changed(batch):
            return False, {}, "concurrent_change"
        lines = [
            ln.strip()
            for ln in ho_out.decode("ascii", "ignore").splitlines()
            if ln.strip()
        ]
        if len(lines) != len(rels):
            return False, {}, "git_error"
        for rel, oid in zip(rels, lines):
            oid_low = oid.lower()
            valid_len = (
                len(oid_low) == expected_hex_len
                if expected_hex_len is not None
                else len(oid_low) in (40, 64)
            )
            if not valid_len or not all(ch in _HEX_CHARS for ch in oid_low):
                return False, {}, "git_error"
            normalized[rel] = oid_low
    return True, normalized, ""


def _run_git(cwd: Path, args: list[str], timeout_s: float) -> tuple[bool, bytes, str]:
    import subprocess  # noqa: PLC0415

    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(0.1, timeout_s),
        )
    except subprocess.TimeoutExpired:
        return False, b"", "time_limit"
    except FileNotFoundError:
        return False, b"", "no_git"
    except OSError:
        return False, b"", "git_error"
    if proc.returncode != 0:
        return False, proc.stderr or b"", "git_error"
    return True, proc.stdout or b"", ""


def _snapshot_git(
    repo_root: Path,
    excluded: list[Path],
    *,
    excluded_untracked_files: frozenset[Path] = frozenset(),
    declared_input_rels: frozenset[str] = frozenset(),
    max_files: int,
    max_dirty_files: int,
    max_bytes: int,
    max_ms: int = DEFAULT_MAX_MS,
    deadline: float,
    started_mono: float,
) -> dict[str, Any]:
    # 懒加载避免与 hooks.guards 形成模块导入环
    from hooks.guards import is_sensitive_path, is_source_file  # noqa: PLC0415

    scope_id = fingerprint(f"git:{repo_root}")[:16]
    hasher = hashlib.sha256()
    hasher.update(b"AGY_WT_GIT_V2\0")

    def _fail_from_reason(reason: str, files: int = 0, nbytes: int = 0) -> dict[str, Any]:
        if reason in ("file_limit", "byte_limit", "time_limit"):
            return _result(
                "truncated", kind="git", scope_id=scope_id, reason=reason,
                file_count=files, total_bytes=nbytes, started_mono=started_mono,
                max_ms=max_ms,
            )
        if reason == "concurrent_change":
            return _result(
                "unstable", kind="git", scope_id=scope_id, reason=reason,
                file_count=files, total_bytes=nbytes, started_mono=started_mono,
                max_ms=max_ms, concurrent_changes=1,
            )
        acc_err = 1 if reason in ("io_error", "no_git", "git_error") else 0
        return _result(
            "unreadable", kind="git", scope_id=scope_id, reason=reason,
            file_count=files, total_bytes=nbytes, started_mono=started_mono,
            max_ms=max_ms, access_errors=acc_err,
        )

    # 仅筛选与当前仓库相交的排除目录（子目录、仓库自身或其祖先目录）；
    # 外部 plugin_data 等不相交目录提前滤除，避免大仓在 ls-files 循环内执行数千次冗余 Path.resolve() 系统调用
    repo_excluded = [
        ex for ex in excluded
        if ex == repo_root or repo_root in ex.parents or ex in repo_root.parents
    ]

    # 先校验所有明确声明的实际输入均严格留在授权仓库内、不含符号链接逃逸且非敏感凭据
    safe_declared: set[str] = set()
    for d_rel in sorted(declared_input_rels):
        if _has_symlink_component_under(repo_root, d_rel):
            return _fail_from_reason("declared_input_symlink")
        if is_sensitive_path(d_rel, {}):
            return _fail_from_reason("sensitive_declared_input")
        try:
            d_abs = (repo_root / d_rel).resolve(strict=False)
            d_abs.relative_to(repo_root)
        except (OSError, RuntimeError, ValueError):
            return _fail_from_reason("declared_input_unverifiable")
        if excluded and _is_excluded(d_abs, excluded):
            continue
        safe_declared.add(d_rel)

    # 1. 索引快照（覆盖已跟踪文件与所有暂存区变更，无需读未修改文件正文；明确声明的实际输入优先于通用过滤）
    rem = deadline - time.monotonic()
    if rem <= 0:
        return _fail_from_reason("time_limit")
    ok_idx, idx_out, idx_err = _run_git(repo_root, ["ls-files", "-s", "-z"], rem)
    if not ok_idx:
        return _fail_from_reason(idx_err or "git_error")

    # 按统一工作区最终生效内容建模：rel -> (mode, git_blob_hash)，使纯 git add / git commit 零内容变动时摘要不变
    effective: dict[str, tuple[str, str]] = {}
    conflicts: list[tuple[str, str, bytes]] = []
    idx_modes: dict[str, str] = {}
    idx_rel_set: set[str] = set()
    idx_count = 0
    obj_algo = "sha1"
    has_idx_algo = False
    has_gitattributes = False
    norm_candidates: dict[str, tuple[tuple[int, int, int], bool]] = {}
    for raw_rec in idx_out.split(b"\0"):
        if not raw_rec:
            continue
        tab = raw_rec.find(b"\t")
        if tab <= 0:
            continue
        meta = raw_rec[:tab]
        parts = meta.split(b" ")
        blob_s = parts[1].decode("ascii", "ignore") if len(parts) >= 2 else ""
        if len(blob_s) == 64:
            obj_algo = "sha256"
            has_idx_algo = True
        elif len(blob_s) == 40:
            has_idx_algo = True
        rel_bytes = raw_rec[tab + 1 :]
        rel = rel_bytes.decode("utf-8", "surrogateescape")
        if rel == ".gitattributes" or rel.endswith("/.gitattributes"):
            has_gitattributes = True
        if rel not in safe_declared and not is_source_file(rel):
            continue
        if repo_excluded:
            try:
                abs_p = (repo_root / rel).resolve(strict=False)
            except OSError:
                continue
            if _is_excluded(abs_p, repo_excluded):
                continue
        mode_s = parts[0].decode("ascii", "ignore") if parts else "100644"
        stage = parts[2].decode("ascii", "ignore") if len(parts) >= 3 else "0"
        idx_count += 1
        if idx_count > max_files:
            return _fail_from_reason("file_limit", files=idx_count)
        idx_rel_set.add(rel)
        if stage != "0":
            conflicts.append((rel, stage, meta))
        else:
            effective[rel] = (mode_s, blob_s)
            idx_modes[rel] = mode_s

    # 2. 工作区与暂存差异及未跟踪文件（自动遵守 .gitignore，忽略无关生成物；明确声明输入优先于通用过滤）
    rem = deadline - time.monotonic()
    if rem <= 0:
        return _fail_from_reason("time_limit", files=idx_count)
    ok_st, st_out, st_err = _run_git(
        repo_root,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=no"],
        rem,
    )
    if not ok_st:
        return _fail_from_reason(st_err or "git_error", files=idx_count)

    tokens = st_out.split(b"\0")
    dirty: list[tuple[str, str]] = []
    disk_hashed_rels: set[str] = set()
    pos = 0
    while pos < len(tokens):
        tok = tokens[pos]
        pos += 1
        if len(tok) < 4:
            continue
        xy = tok[:2].decode("ascii", "ignore")
        rel = tok[3:].decode("utf-8", "surrogateescape")
        if ("R" in xy or "C" in xy) and pos < len(tokens):
            pos += 1
        if rel == ".gitattributes" or rel.endswith("/.gitattributes"):
            has_gitattributes = True
        if rel not in safe_declared and not is_source_file(rel):
            continue
        abs_p: Path | None = None
        if repo_excluded or (xy == "??" and excluded_untracked_files):
            try:
                abs_p = (repo_root / rel).resolve(strict=False)
            except OSError:
                continue
            if repo_excluded and _is_excluded(abs_p, repo_excluded):
                continue
        if (
            xy == "??"
            and excluded_untracked_files
            and abs_p is not None
            and abs_p in excluded_untracked_files
            and not _has_symlink_component_under(repo_root, rel)
        ):
            try:
                if stat.S_ISREG(os.lstat(abs_p).st_mode):
                    continue
            except OSError:
                pass
        dirty.append((rel, xy))
        if len(dirty) > max_dirty_files:
            return _fail_from_reason("file_limit", files=idx_count + len(dirty))

    dirty.sort(key=lambda item: (item[0], item[1]))
    total_bytes = 0
    for rel, xy in dirty:
        if time.monotonic() > deadline:
            return _fail_from_reason("time_limit", files=idx_count, nbytes=total_bytes)
        # 仅当工作区相对索引存在实际差异或为未跟踪文件时读取磁盘覆盖索引项；
        # 仅已暂存且工作区与索引一致（xy[1] == " "）时，步 1 索引条目已精确代表最终生效内容。
        wt_differs = xy == "??" or len(xy) < 2 or xy[1] != " "
        if not wt_differs:
            continue
        if idx_modes.get(rel) == "160000":
            # 子模块目录脏态不可按普通文件读取，保留基线提交并叠加脏标记防漏检
            base_blob = effective.get(rel, ("160000", ""))[1]
            effective[rel] = ("160000", f"{base_blob}:dirty:{xy}")
            disk_hashed_rels.add(rel)
            continue
        blob_meta: dict[str, Any] = {}
        ok_f, f_mode, f_blob, nread, f_err = _hash_git_blob_stable(
            repo_root / rel,
            max_bytes - total_bytes,
            deadline,
            obj_algo=obj_algo,
            fallback_mode=idx_modes.get(rel, "100644"),
            meta_out=blob_meta,
        )
        total_bytes += nread
        if not ok_f:
            return _fail_from_reason(f_err, files=idx_count, nbytes=total_bytes)
        disk_hashed_rels.add(rel)
        if f_mode == "D":
            effective.pop(rel, None)
            norm_candidates.pop(rel, None)
        else:
            effective[rel] = (f_mode, f_blob)
            if f_mode in ("100644", "100755") and "statSig" in blob_meta:
                norm_candidates[rel] = (blob_meta["statSig"], bool(blob_meta.get("hasCr")))

    # 3. 核验所有未在步 2 磁盘哈希过的已明确声明输入正文：
    #    - 覆盖被 .gitignore 忽略或缺失的声明夹具；
    #    - 覆盖被 git update-index --assume-unchanged / --skip-worktree 隐藏变更的已跟踪声明输入；
    #    - 严格限定在授权 safe_declared 内纯只读哈希，绝不扩大读取未声明文件，绝不修改 Git 索引或权限，
    #      并完整受文件数、字节数与时间上限约束。
    extra_declared_count = 0
    hashed_declared_count = 0
    for d_rel in sorted(safe_declared):
        if time.monotonic() > deadline:
            return _fail_from_reason(
                "time_limit",
                files=idx_count + extra_declared_count,
                nbytes=total_bytes,
            )
        if d_rel in disk_hashed_rels:
            continue
        d_path = repo_root / d_rel
        if d_rel not in idx_rel_set:
            extra_declared_count += 1
            if idx_count + extra_declared_count > max_files:
                return _fail_from_reason(
                    "file_limit",
                    files=idx_count + extra_declared_count,
                    nbytes=total_bytes,
                )
        hashed_declared_count += 1
        if len(dirty) + hashed_declared_count > max_dirty_files:
            return _fail_from_reason(
                "file_limit",
                files=idx_count + len(dirty) + extra_declared_count,
                nbytes=total_bytes,
            )
        try:
            d_st = os.lstat(d_path)
        except FileNotFoundError:
            d_st = None
        except OSError:
            return _fail_from_reason(
                "io_error",
                files=idx_count + extra_declared_count,
                nbytes=total_bytes,
            )
        if d_st is not None and not stat.S_ISREG(d_st.st_mode):
            return _fail_from_reason(
                "io_error",
                files=idx_count + extra_declared_count,
                nbytes=total_bytes,
            )
        d_meta: dict[str, Any] = {}
        ok_f, f_mode, f_blob, nread, f_err = _hash_git_blob_stable(
            d_path,
            max_bytes - total_bytes,
            deadline,
            obj_algo=obj_algo,
            fallback_mode=idx_modes.get(d_rel, "100644"),
            meta_out=d_meta,
        )
        total_bytes += nread
        if not ok_f:
            return _fail_from_reason(
                f_err,
                files=idx_count + extra_declared_count,
                nbytes=total_bytes,
            )
        if f_mode == "D":
            effective.pop(d_rel, None)
            norm_candidates.pop(d_rel, None)
        else:
            effective[d_rel] = (f_mode, f_blob)
            if f_mode in ("100644", "100755") and "statSig" in d_meta:
                norm_candidates[d_rel] = (d_meta["statSig"], bool(d_meta.get("hasCr")))

    # 4. 仅当脏/声明普通文件含 CR 或仓库存在 .gitattributes / .git/info/attributes 时，
    #    批量调用纯只读 git hash-object 对齐 core.autocrlf 与 .gitattributes 规范化结果，
    #    使 Windows CRLF 与跨平台行尾转换在 git add / git commit 前后保持严格一致的摘要。
    if norm_candidates:
        if not has_gitattributes:
            try:
                if os.path.lexists(repo_root / ".git" / "info" / "attributes"):
                    has_gitattributes = True
            except OSError:
                pass
        to_norm = [
            (rel, sig)
            for rel, (sig, has_cr) in sorted(norm_candidates.items())
            if has_gitattributes or has_cr
        ]
        if to_norm:
            expected_len = (64 if obj_algo == "sha256" else 40) if has_idx_algo else None
            ok_n, norm_blobs, n_err = _normalize_git_blobs_batch(
                repo_root,
                to_norm,
                expected_hex_len=expected_len,
                deadline=deadline,
            )
            if not ok_n:
                return _fail_from_reason(
                    n_err,
                    files=idx_count + extra_declared_count,
                    nbytes=total_bytes,
                )
            for rel, oid in norm_blobs.items():
                if rel in effective:
                    effective[rel] = (effective[rel][0], oid)

    conflicts.sort(key=lambda item: (item[0], item[1]))
    for rel, _, meta in conflicts:
        hasher.update(b"C\0")
        hasher.update(meta)
        hasher.update(b"\0")
        hasher.update(rel.encode("utf-8", "surrogateescape"))
        hasher.update(b"\0")

    for rel in sorted(effective):
        f_mode, f_blob = effective[rel]
        hasher.update(b"F\0")
        hasher.update(f_mode.encode("ascii", "ignore"))
        hasher.update(b"\0")
        hasher.update(f_blob.encode("ascii", "ignore"))
        hasher.update(b"\0")
        hasher.update(rel.encode("utf-8", "surrogateescape"))
        hasher.update(b"\0")

    return _result(
        "ok",
        kind="git",
        scope_id=scope_id,
        digest=hasher.hexdigest()[:32],
        file_count=len(effective) + len(conflicts),
        total_bytes=total_bytes,
        started_mono=started_mono,
        max_ms=max_ms,
    )


def _collect_declared_files(
    root: Path,
    declared_files: Iterable[str],
    excluded: list[Path],
) -> dict[str, Path]:
    """收集位于 root 内、未被排除且属于源码文件的声明路径映射。"""
    from hooks.guards import is_source_file  # noqa: PLC0415

    candidates: dict[str, Path] = {}
    for raw in declared_files:
        if not isinstance(raw, str):
            continue
        text = raw.strip()
        if not text or "\x00" in text:
            continue
        try:
            p = Path(text).expanduser()
            abs_p = p.resolve(strict=False) if p.is_absolute() else (root / p).resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            continue
        if abs_p != root and root not in abs_p.parents:
            continue
        if excluded and _is_excluded(abs_p, excluded):
            continue
        rel = abs_p.relative_to(root).as_posix()
        if not rel or not is_source_file(rel):
            continue
        candidates[rel] = abs_p
    return candidates


def has_verifiable_workspace(
    workspace_dir: str | Path | None,
    *,
    declared_files: Iterable[str] = (),
    exclude_dirs: Iterable[str | Path] = (),
    require_files: bool = False,
) -> bool:
    """判断工作区是否为可核验的真实目录（Git 仓库、已有文件基线或存在真实声明源码文件）。"""
    ws_root = _resolve_dir(workspace_dir)
    if ws_root is None:
        return False
    if _has_git_marker(ws_root) or require_files:
        return True
    excluded = [d for raw in exclude_dirs if (d := _resolve_dir(raw)) is not None]
    candidates = _collect_declared_files(ws_root, declared_files, excluded)
    return any(os.path.lexists(p) for p in candidates.values())


def _snapshot_declared_files(
    root: Path,
    declared_files: Iterable[str],
    excluded: list[Path],
    *,
    require_files: bool,
    max_files: int,
    max_bytes: int,
    max_ms: int = DEFAULT_MAX_MS,
    deadline: float,
    started_mono: float,
) -> dict[str, Any]:
    scope_id = fingerprint(f"files:{root}")[:16]
    candidates = _collect_declared_files(root, declared_files, excluded)

    if not candidates:
        if require_files:
            digest = hashlib.sha256(b"AGY_WT_FILES_V1\0EMPTY\0").hexdigest()[:32]
            return _result("ok", kind="files", scope_id=scope_id, digest=digest, started_mono=started_mono, max_ms=max_ms)
        return _result("none", reason="no_declared_files", started_mono=started_mono, max_ms=max_ms)

    existing_any = any(os.path.lexists(p) for p in candidates.values())
    if not existing_any and not require_files:
        # 兼容不创建真实磁盘文件的纯合成测试：未建立文件基线且目标均不存在时不强制扫描
        return _result("none", reason="no_existing_files", started_mono=started_mono, max_ms=max_ms)

    if len(candidates) > max_files:
        return _result(
            "truncated", kind="files", scope_id=scope_id, reason="file_limit",
            file_count=len(candidates), started_mono=started_mono, max_ms=max_ms,
        )

    hasher = hashlib.sha256()
    hasher.update(b"AGY_WT_FILES_V1\0")
    total_bytes = 0
    for rel in sorted(candidates):
        if time.monotonic() > deadline:
            return _result(
                "truncated", kind="files", scope_id=scope_id, reason="time_limit",
                file_count=len(candidates), total_bytes=total_bytes, started_mono=started_mono, max_ms=max_ms,
            )
        hasher.update(b"N\0")
        hasher.update(rel.encode("utf-8", "surrogateescape"))
        hasher.update(b"\0")
        ok_f, nread, f_err = _hash_file_stable(
            hasher, candidates[rel], max_bytes - total_bytes, deadline
        )
        total_bytes += nread
        if not ok_f:
            st = "truncated" if f_err in ("byte_limit", "time_limit") else (
                "unstable" if f_err == "concurrent_change" else "unreadable"
            )
            return _result(
                st, kind="files", scope_id=scope_id, reason=f_err,
                file_count=len(candidates), total_bytes=total_bytes, started_mono=started_mono,
                max_ms=max_ms,
                access_errors=1 if f_err == "io_error" else 0,
                concurrent_changes=1 if f_err == "concurrent_change" else 0,
            )

    return _result(
        "ok",
        kind="files",
        scope_id=scope_id,
        digest=hasher.hexdigest()[:32],
        file_count=len(candidates),
        total_bytes=total_bytes,
        started_mono=started_mono,
        max_ms=max_ms,
    )


def snapshot_worktree(
    workspace_dir: str | Path | None,
    *,
    exec_dir: str | Path | None = None,
    declared_files: Iterable[str] = (),
    exclude_dirs: Iterable[str | Path] = (),
    exclude_untracked_files: Iterable[str | Path] = (),
    require_files: bool = False,
    max_files: int | None = None,
    max_dirty_files: int | None = None,
    max_bytes: int | None = None,
    max_ms: int | None = None,
) -> dict[str, Any]:
    """计算当前工作树的脱敏内容摘要（应在会话写锁外调用）。"""
    started = time.monotonic()
    eff_max_files = max_files if type(max_files) is int and max_files > 0 else _env_int("AGY_PILOT_WORKTREE_MAX_FILES", DEFAULT_MAX_FILES)
    eff_max_dirty = max_dirty_files if type(max_dirty_files) is int and max_dirty_files > 0 else _env_int("AGY_PILOT_WORKTREE_MAX_DIRTY_FILES", DEFAULT_MAX_DIRTY_FILES)
    eff_max_bytes = max_bytes if type(max_bytes) is int and max_bytes > 0 else _env_int("AGY_PILOT_WORKTREE_MAX_BYTES", DEFAULT_MAX_BYTES)
    eff_max_ms = max_ms if type(max_ms) is int and max_ms > 0 else _env_int("AGY_PILOT_WORKTREE_MAX_MS", DEFAULT_MAX_MS)
    deadline = started + (eff_max_ms / 1000.0)

    has_exec_dir = exec_dir is not None and bool(str(exec_dir).strip())
    ws_resolved = _resolve_dir(workspace_dir)
    if has_exec_dir:
        target = _resolve_dir(exec_dir)
        if target is None:
            # 显式传入的命令目录无效时绝不静默回退到 workspace_dir
            if has_verifiable_workspace(
                workspace_dir,
                declared_files=declared_files,
                exclude_dirs=exclude_dirs,
                require_files=require_files,
            ):
                return _result("unreadable", reason="invalid_exec_dir", started_mono=started)
            return _result("none", reason="invalid_exec_dir", started_mono=started)
    else:
        target = ws_resolved
        if target is None:
            return _result("none", reason="no_root", started_mono=started)

    excluded = [d for raw in exclude_dirs if (d := _resolve_dir(raw)) is not None]

    # 仅解析严格校验通过的未跟踪单文件排除集，且必须排除任何已声明编辑或发布输入文件
    def _resolve_declared_under(bases: Iterable[Path | None]) -> set[Path]:
        out_paths: set[Path] = set()
        valid_bases = [b for b in bases if b is not None]
        for raw_df in declared_files:
            if not isinstance(raw_df, str) or not raw_df.strip() or "\x00" in raw_df:
                continue
            try:
                dp = Path(raw_df.strip()).expanduser()
                if dp.is_absolute():
                    out_paths.add(dp.resolve(strict=False))
                else:
                    for base_dir in valid_bases:
                        out_paths.add((base_dir / dp).resolve(strict=False))
            except (OSError, RuntimeError, ValueError):
                continue
        return out_paths

    declared_resolved = _resolve_declared_under((target, ws_resolved))
    untracked_excl_set: set[Path] = set()
    if exclude_untracked_files:
        from hooks.guards import is_release_input_file  # noqa: PLC0415

        for raw_uf in exclude_untracked_files:
            rf = _resolve_regular_file_no_symlink(raw_uf)
            if rf is None or rf in declared_resolved:
                continue
            if is_release_input_file(str(rf)):
                continue
            untracked_excl_set.add(rf)
    excluded_untracked = frozenset(untracked_excl_set)

    # 优先检测 Git 仓库根（先用纯 stat 向上找 .git 短路，避免非 Git 目录频繁 fork git）
    if _has_git_marker(target):
        ok_top, top_out, top_err = _run_git(target, ["rev-parse", "--show-toplevel"], max(0.1, deadline - time.monotonic()))
        if ok_top:
            repo_root = _resolve_dir(top_out.decode("utf-8", "surrogateescape").strip())
            if repo_root is not None:
                # 同步读取授权交付输入清单（.agents/pilot-checks.json files）并按 repo_root 解析已声明路径
                ok_manifest, m_rels, m_abs, invalid_declared = _load_manifest_declared_inputs(repo_root)
                if invalid_declared:
                    scope_id = fingerprint(f"git:{repo_root}")[:16]
                    return _result(
                        "unreadable",
                        kind="git",
                        scope_id=scope_id,
                        reason="declared_input_unverifiable",
                        started_mono=started,
                    )
                repo_declared = _resolve_declared_under((repo_root,))
                declared_input_rels: set[str] = set(m_rels) if ok_manifest else set()
                for df_abs in repo_declared:
                    if excluded and _is_excluded(df_abs, excluded):
                        continue
                    try:
                        df_rel = df_abs.relative_to(repo_root).as_posix()
                    except ValueError:
                        continue
                    if df_rel and df_rel != ".":
                        declared_input_rels.add(df_rel)

                safe_untracked = excluded_untracked
                if safe_untracked:
                    from hooks.guards import is_release_input_file  # noqa: PLC0415

                    cand_rel: list[tuple[Path, str]] = []
                    for uf in safe_untracked:
                        if uf in repo_declared:
                            continue
                        try:
                            rel_u = uf.relative_to(repo_root).as_posix()
                        except ValueError:
                            continue
                        if is_release_input_file(rel_u):
                            continue
                        cand_rel.append((uf, rel_u))
                    if cand_rel:
                        if not ok_manifest:
                            safe_untracked = frozenset()
                        else:
                            safe_untracked = frozenset(
                                uf
                                for uf, rel_u in cand_rel
                                if rel_u not in m_rels and uf not in m_abs
                            )
                    else:
                        safe_untracked = frozenset()
                return _snapshot_git(
                    repo_root,
                    excluded,
                    excluded_untracked_files=safe_untracked,
                    declared_input_rels=frozenset(declared_input_rels),
                    max_files=eff_max_files,
                    max_dirty_files=eff_max_dirty,
                    max_bytes=eff_max_bytes,
                    max_ms=eff_max_ms,
                    deadline=deadline,
                    started_mono=started,
                )
        elif top_err == "time_limit":
            scope_id = fingerprint(f"git:{target}")[:16]
            return _result("truncated", kind="git", scope_id=scope_id, reason="time_limit", started_mono=started, max_ms=eff_max_ms)

    # 合法命令目录位于工作区外（如独立非 Git 目录）时不借用 workspace_dir 扫描；
    # 若命令目录为工作区本身或其子目录，仍以工作区根解析相对声明文件路径。
    ws_root = ws_resolved
    if ws_root is None or (has_exec_dir and target != ws_root and ws_root not in target.parents):
        ws_root = target
    return _snapshot_declared_files(
        ws_root,
        declared_files,
        excluded,
        require_files=require_files,
        max_files=eff_max_dirty,
        max_bytes=eff_max_bytes,
        max_ms=eff_max_ms,
        deadline=deadline,
        started_mono=started,
    )
