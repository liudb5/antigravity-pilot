#!/usr/bin/env python3
"""Build a deterministic, self-contained AGY Pilot distribution."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hooks.privacy_scanner import check_panel_freshness, run_privacy_audit

FILES = (
    "plugin.json", "hooks.json", "mcp_config.json", "README.md", "README.en.md", "CHANGELOG.md", "LICENSE",
    "scripts/pilot_cli.py", "scripts/install.sh", "scripts/install.ps1", "assets/logo.svg",
    "mcp/panel/panel.html", "mcp/server.py", "rules/AGENTS.md", "sidecars/main-model/sidecar.json",
    "advisor/__init__.py", "advisor/advisor.py", "advisor/catalog.json",
)
PATTERNS = ("core/*.py", "hooks/*.py", "skills/*/SKILL.md", "agents/*.md",
            "docs/*.md", "docs/screenshots/*.png")


def build() -> Path:
    version = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?", version):
        raise ValueError("Invalid plugin version")
    if not check_panel_freshness(ROOT)["fresh"]:
        raise ValueError("Panel is missing or out of date. Run npm --prefix ui-src run build.")
    if not run_privacy_audit(ROOT)["passed"]:
        raise ValueError("Offline privacy checks failed")
    files = [ROOT / rel for rel in FILES]
    for pattern in PATTERNS:
        matching = sorted(ROOT.glob(pattern))
        if not matching:
            raise ValueError("Missing runtime or documentation files for " + pattern)
        files.extend(matching)
    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    name = f"agy-pilot-v{version}.zip"
    with TemporaryDirectory(dir=out) as staging:
        package = Path(staging) / name
        with ZipFile(package, "w") as archive:
            for path in sorted(files):
                if path.is_symlink() or not path.is_file() or path.resolve() != path:
                    raise ValueError("Unexpected distribution entry " + path.name)
                info = ZipInfo(path.relative_to(ROOT).as_posix())
                info.create_system = 3
                info.compress_type = ZIP_DEFLATED
                info.external_attr = (0o100755 if path.name in ("install.sh", "pilot_cli.py") else 0o100644) << 16
                archive.writestr(info, path.read_bytes())
        with ZipFile(package) as archive:
            if archive.testzip() is not None:
                raise ValueError("Package failed CRC verification")
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        hashes = Path(staging) / "SHA256SUMS.txt"
        hashes.write_bytes(f"{digest}  {name}\n".encode("ascii"))
        os.replace(package, out / name)
        os.replace(hashes, out / hashes.name)
    return out / name


if __name__ == "__main__":
    print(build())
