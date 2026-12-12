#!/usr/bin/env python3
"""Build the standalone skill from a reviewed allowlist without touching plugin artifacts."""
from __future__ import annotations

import argparse
import ast
import hashlib
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
NAME = "pilot-release-check"
SOURCE = ROOT / "standalone" / NAME
DIST = ROOT / "dist"
SHARED = ROOT / "core/assertion_audit.py"
MARKER = "# Standalone adapter. Refresh the prefix with scripts/package_skill.py --sync-core."
FILES = (
    "SKILL.md", "agents/openai.yaml", "references/evidence-format.md", "references/report-examples.md",
    "references/ui-verification.md", "scripts/assertion_audit.py", "scripts/checks.py",
)
IMPORTS = {"__future__", "ast", "json", "os", "re", "sys", "textwrap", "typing", "warnings"}


def read_file(root, relative):
    path = root / relative
    if not path.is_file() or path.resolve() != path:
        raise ValueError("Missing or linked skill file " + relative)
    return path.read_text(encoding="utf-8")


def shared_adapter(source):
    # Preserve the CLI suffix. No sibling import is available in a single-script host.
    if source.count(MARKER) != 1:
        raise ValueError("Expected one adapter boundary")
    return SHARED.read_text(encoding="utf-8").rstrip() + "\n\n" + MARKER + source.split(MARKER, 1)[1]


def check_script(name, text):
    if len(text.encode("utf-8")) >= 20_000:
        raise ValueError("Split the script to keep it below 20 KB")
    tree = ast.parse(text, filename=name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            modules = {node.module} if not node.level else {None}
        else:
            modules = set()
        if not modules <= IMPORTS:
            raise ValueError("Unexpected dependency in " + name)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"__import__", "exec", "eval", "open", "compile"}:
                raise ValueError("Unexpected dynamic or file access in " + name)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen", "open", "spawn", "execv"}:
                raise ValueError("Unexpected process or file access in " + name)


def contents(root=SOURCE):
    files = {rel: read_file(root, rel) for rel in FILES}
    skill = files["SKILL.md"]
    front, separator, body = skill[4:].partition("\n---\n")
    if not skill.startswith("---\n") or not separator or not body.strip():
        raise ValueError("Invalid SKILL.md")
    version = re.search(r'^  version: "(\d+\.\d+\.\d+)"$', front, re.M)
    if (not version or ("name: " + NAME) not in front.splitlines()
            or not re.search(r"^description: \S", front, re.M) or "$" + NAME not in files["agents/openai.yaml"]):
        raise ValueError("Missing or inconsistent skill metadata")
    refs = set(re.findall(r"\]\(([^)]+)\)", body))
    if refs != {p for p in files if p.startswith(("references/", "scripts/"))}:
        raise ValueError("Missing or unexpected link in SKILL.md")
    adapter = files["scripts/assertion_audit.py"]
    if adapter != shared_adapter(adapter):
        raise ValueError("Stale assertion code. Run python3 scripts/package_skill.py --sync-core")
    for name, text in files.items():
        if not text.strip() or "[TODO" in text:
            raise ValueError("Unfinished skill file " + name)
        if name.endswith(".py"):
            check_script(name, text)
    return f"{NAME}-v{version[1]}.zip", {f"{NAME}/{p}": files[p].encode("utf-8") for p in sorted(files)}


def build(output=DIST):
    name, files = contents()
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as staging:
        package = Path(staging) / name
        with ZipFile(package, "w") as archive:
            for rel, payload in files.items():
                info = ZipInfo(rel)
                info.create_system = 3
                info.compress_type = ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, payload)
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        check = package.with_suffix(".zip.sha256")
        check.write_bytes(f"{digest}  {name}\n".encode("ascii"))
        os.replace(package, output / name)
        os.replace(check, output / check.name)
    return output / name


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sync-core", action="store_true", help="Refresh the embedded assertion detector first")
    args = parser.parse_args()
    if args.sync_core:
        path = "scripts/assertion_audit.py"
        (SOURCE / path).write_bytes(shared_adapter(read_file(SOURCE, path)).encode("utf-8"))
    print(build())
