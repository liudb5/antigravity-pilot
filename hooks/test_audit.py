"""Normalize host edits, including literal empty replacements, for the offline analyzer."""
from __future__ import annotations

from typing import Any

from core.assertion_audit import compare_hunks, is_test_file_path, mask_code_for_audit
from core.redaction import safe_path

__all__ = ["detect_test_assertion_weakening", "is_test_file_path", "mask_code_for_audit"]


def _text(obj: dict, *keys: str) -> str | None:
    return next((obj[k] for k in keys if isinstance(obj.get(k), str)), None)


def detect_test_assertion_weakening(tool_name: str, args: dict[str, Any] | None) -> dict | None:
    if not isinstance(args, dict) or args.get("dryRun") is True:
        return None
    edits = args.get("edits", [args]) if tool_name == "apply_edits" else [args]
    if not isinstance(edits, list):
        return None
    hunks = []
    incomplete = []
    for edit in edits:
        if not isinstance(edit, dict):
            continue
        path = _text(edit, "Path", "path", "TargetFile", "targetFile", "AbsolutePath", "file_path", "filePath")
        if not path or not is_test_file_path(path) or not safe_path(path):
            continue
        chunks = next((edit[k] for k in ("hunks", "Edits", "ReplacementChunks", "replacementChunks")
                       if isinstance(edit.get(k), list)), [edit])
        for change in chunks:
            if not isinstance(change, dict):
                continue
            old = _text(change, "Target", "target", "TargetContent", "targetContent", "old_text",
                        "oldText", "find", "oldContent", "OldContent", "before")
            new = _text(change, "Replacement", "replacement", "ReplacementContent", "replacementContent",
                        "new_text", "newText", "replace", "Content", "content", "newContent", "after")
            if old is not None and new is not None and old != new:
                hunks.append((path, old, new))
            elif old is None and new is not None and tool_name in ("write_file", "write_to_file"):
                incomplete.append(path.replace("\\", "/").rsplit("/", 1)[-1])
    result = compare_hunks(hunks)
    if not result and incomplete:
        return {"level": "unknown", "files": incomplete[:5], "droppedAssert": 0, "addedSkip": 0}
    return result
