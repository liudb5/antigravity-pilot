#!/usr/bin/env python3
"""Verify the release checksum and exercise its entry points outside the repository."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

DIST = Path(__file__).resolve().parents[1] / "dist"


def check_package() -> None:
    digest, name = (DIST / "SHA256SUMS.txt").read_text(encoding="ascii").split()
    if name != Path(name).name or not name.endswith(".zip"):
        raise ValueError("Invalid ZIP filename")
    package = DIST / name
    if hashlib.sha256(package.read_bytes()).hexdigest() != digest:
        raise ValueError("SHA-256 mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "plugin"
        state = Path(tmp) / "data"
        env = {**os.environ, "HOME": tmp, "USERPROFILE": tmp, "PLUGIN_ROOT": str(root),
               "PLUGIN_DATA": str(state), "PYTHONUTF8": "1", "PYTHONPATH": ""}
        with ZipFile(package) as archive:
            for entry in archive.namelist():
                if (Path(entry).is_absolute() or ".." in Path(entry).parts or "\\" in entry
                        or entry.startswith(("tests/", "ui-src/", ".")) or "__pycache__" in entry):
                    raise ValueError("Unexpected entry " + entry)
            archive.extractall(root)
        version = json.loads((root / "plugin.json").read_text(encoding="utf-8"))["version"]
        if name != f"agy-pilot-v{version}.zip":
            raise ValueError("Manifest and archive version differ")

        def run(*args: str, message: dict | None = None) -> dict:
            result = subprocess.run(
                [sys.executable, "-B", *args], cwd=root, env=env, check=True, timeout=20,
                input=json.dumps(message) + "\n" if message else "", encoding="utf-8",
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            if result.stderr:
                raise RuntimeError(result.stderr[:300])
            return json.loads(result.stdout)

        cli = "scripts/pilot_cli.py"
        if not run(cli, "--privacy-audit")["passed"]:
            raise ValueError("Privacy checks failed")
        event = {"conversationId": "package-test"}
        run("hooks/engine.py", message={**event, "hookEventName": "SessionStart"})
        for cmd, code in (("npm test", 1), ("npm run lint", 0)):
            run("hooks/engine.py", message={
                **event, "hookEventName": "PostToolUse", "exitCode": code,
                "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}
            })
        report = run(cli, "--verification", "package-test", "--json")
        if report["passed"] is not False or [r["status"] for r in report["checks"]] != ["failed", "passed"]:
            raise ValueError("Unexpected verification result in packaged CLI")
        response = run("mcp/server.py", message={
            "jsonrpc": "2.0", "id": 1, "method": "resources/read",
            "params": {"uri": "ui://agy-pilot/panel.html"}
        })
        if response["result"]["contents"][0]["text"] != (root / "mcp/panel/panel.html").read_text(encoding="utf-8"):
            raise ValueError("MCP panel content mismatch")
        print(f"Verified {name} / SHA-256, extracted hooks, CLI, evidence and MCP panel")


if __name__ == "__main__":
    check_package()
