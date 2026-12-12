#!/usr/bin/env python3
"""Check a locally built ZIP, run isolated samples, optionally test host discovery."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Timer
from zipfile import ZipFile

if __package__:
    from .package_skill import DIST, NAME, contents
else:
    from package_skill import DIST, NAME, contents


def verify_archive(output=DIST):
    name, expected = contents()
    path = output / name
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if path.with_suffix(".zip.sha256").read_text(encoding="ascii").strip() != f"{digest}  {name}":
        raise ValueError("SHA-256 mismatch")
    with ZipFile(path) as archive:
        if archive.namelist() != list(expected):
            raise ValueError("Unexpected ZIP entries or ordering")
        for info in archive.infolist():
            payload = expected[info.filename]
            if (info.external_attr >> 16 != 0o100644 or info.file_size != len(payload)
                    or archive.read(info) != payload):
                raise ValueError("Archive does not match its source")
    return path


def check_helpers(root):
    # Isolate each script from the checkout, its sibling and site-packages.
    for name in ("assertion_audit", "checks"):
        with TemporaryDirectory() as sandbox:
            script = Path(sandbox) / "isolated.py"
            shutil.copyfile(root / "scripts" / (name + ".py"), script)

            def run(payload, expected_code):
                result = subprocess.run([sys.executable, "-I", "-S", "-B", script.name],
                                        cwd=sandbox, input=json.dumps(payload).encode(), capture_output=True, timeout=20)
                if result.returncode != expected_code or result.stderr:
                    raise RuntimeError(f"{name} returned {result.returncode}, expected {expected_code}")
                return json.loads(result.stdout)

            if name == "assertion_audit":
                flags = run({"changes": [{"file": "test_cart.py", "before": "assert total == 8",
                                          "after": "assert total > 0", "line": 7}]}, 3)
                if flags["review"] != ["change-1"] or flags["findings"][0]["line"] != 7:
                    raise ValueError("Audit missed a changed expectation")
                run({"changes": []}, 0)
            else:
                def check(label, code):
                    return {"revision": "r2", "check": label, "exit": code, "complete": True}
                data = {"revision": "r2", "required": ["lint", "unit"],
                        "runs": [check("unit", 1), check("lint", 0)], "review": flags["review"]}
                if run(data, 1)["outcome"] != "BLOCKED":
                    raise ValueError("Later lint hid a failure")
                data["runs"].append(check("unit", 0))
                if run(data, 3)["outcome"] != "INCOMPLETE":
                    raise ValueError("Unresolved review lost")
                data["review"] = []
                if run(data, 0)["outcome"] != "READY":
                    raise ValueError("Full rerun failed to clear the failure")
            run({"unexpected": []}, 2)
            if list(Path(sandbox).iterdir()) != [script]:
                raise ValueError("Helper created additional files")


def check_codex(binary, project, env):
    """Read skill metadata through the local app server, without starting a model turn."""
    app = subprocess.Popen([binary, "app-server", "--listen", "stdio://"], cwd=project, env=env,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, encoding="utf-8")
    timer = Timer(30, app.kill)
    timer.start()
    try:
        def request(method, params, sequence=None):
            msg = {"method": method, "params": params}
            if sequence is not None:
                msg["id"] = sequence
            app.stdin.write(json.dumps(msg) + "\n")
            app.stdin.flush()
            if sequence is None:
                return
            for line in app.stdout:
                reply = json.loads(line)
                if reply.get("id") == sequence:
                    if "error" in reply:
                        raise RuntimeError("Codex RPC error for " + method)
                    return reply["result"]
            raise RuntimeError("No Codex response for " + method)
        request("initialize", {"clientInfo": {"name": "pilot_qa", "version": "1.0"}}, 1)
        request("initialized", {})
        listing = request("skills/list", {"cwds": [str(project)], "forceReload": True}, 2)
        found = [s for group in listing["data"] for s in group["skills"] if s["name"] == NAME]
        target = project / ".agents" / "skills" / NAME / "SKILL.md"
        if (len(found) != 1 or not found[0]["enabled"] or Path(found[0]["path"]).resolve() != target.resolve()
                or found[0]["scope"] != "repo" or any(d.get("errors") for d in listing["data"])):
            raise ValueError("Project skill unavailable or ambiguous")
        print("Codex detected the enabled project skill")
    finally:
        timer.cancel()
        app.stdin.close()
        try:
            app.wait(timeout=6)
        except subprocess.TimeoutExpired:
            app.kill()
            app.wait()
        app.stdout.close()


def verify(output=DIST, codex=None, agy=None):
    path = verify_archive(output)
    with TemporaryDirectory() as temporary:
        base = Path(temporary).resolve()
        home, project = base / "home", base / "project"
        (home / ".codex").mkdir(parents=True)
        target = project / ".agents" / "skills"
        with ZipFile(path) as archive:
            archive.extractall(target)
        check_helpers(target / NAME)
        print(f"Verified {path.name} / SHA-256, contents, isolated checks and assertion scripts")
        env = {key: os.environ[key] for key in ("PATH", "TMPDIR", "LANG", "LC_ALL", "SystemRoot", "TEMP", "TMP")
               if key in os.environ}
        env.update(HOME=str(home), USERPROFILE=str(home), CODEX_HOME=str(home / ".codex"))
        if codex:
            check_codex(codex, project, env)
        if agy:
            # agy validates plugins. The test-only wrapper does not enter the standalone ZIP.
            wrapper = base / "validation"
            shutil.copytree(target / NAME, wrapper / "skills" / NAME)
            (wrapper / "plugin.json").write_text(json.dumps({
                "name": "pilot-skill-test", "description": "Local validation fixture", "version": "0.1.0"
            }), encoding="utf-8")
            done = subprocess.run([agy, "plugin", "validate", "--strict", "--json", str(wrapper)],
                                  cwd=base, env=env, capture_output=True, timeout=30, check=True)
            validation = json.loads(done.stdout)
            if validation.get("components", {}).get("skills") != 1:
                raise ValueError("Expected one skill in the validation wrapper")
            print("Antigravity validated one skill in a temporary plugin")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codex", metavar="PATH", help="Optional path to a local Codex CLI")
    parser.add_argument("--agy", metavar="PATH", help="Optional path to a local Antigravity CLI")
    args = parser.parse_args()
    verify(codex=args.codex, agy=args.agy)
