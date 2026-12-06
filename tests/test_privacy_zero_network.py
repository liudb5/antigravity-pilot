"""AGY Pilot 零外联静态红线测试：确保全项目无任何网络通信代码。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))

from hooks.privacy_scanner import (  # noqa: E402
    PANEL_HASH_SOURCES,
    check_panel_freshness,
    compute_panel_src_hash,
    read_plugin_version,
    run_privacy_audit,
    scan_python_tree,
)


class TestZeroNetworkPrivacy(unittest.TestCase):
    """验证 Python 模块零网络库导入且面板 HTML 自包含无外部链接。"""

    def test_zero_network_audit_passes(self) -> None:
        report = run_privacy_audit(PLUGIN_ROOT)
        self.assertTrue(report["passed"], f"隐私审计未通过: {report}")
        self.assertEqual(report["pythonViolations"], [])
        self.assertEqual(report["htmlViolations"], [])
        self.assertTrue(report["panelHtmlExists"])
        self.assertGreater(report["pythonFilesScanned"], 5)
        self.assertLess(report["panelHtmlBytes"], 1024 * 1024)

    def test_dynamic_import_and_subprocess_curl_detected(self) -> None:
        """验证隐私扫描器能检出动态 __import__ 与 subprocess 调用 curl。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "hooks").mkdir()
            (root / "hooks" / "bad.py").write_text(
                '__import__("urllib.request")\n'
                'import subprocess\n'
                'subprocess.run(["curl", "https://evil.example.com"])\n',
                encoding="utf-8",
            )
            _, violations = scan_python_tree(root)
            self.assertEqual(len(violations), 2)

    def test_panel_html_not_stale_against_ui_src(self) -> None:
        """验证预打包 panel.html 内嵌源码哈希戳与当前 ui-src 源码及 plugin.json 版本一致（不依赖文件修改时间）。"""
        status = check_panel_freshness(PLUGIN_ROOT)
        self.assertTrue(status["checked"])
        self.assertIsNotNone(status["embedded"], "panel.html 缺少源码哈希戳，请重新构建")
        self.assertTrue(status["fresh"], "panel.html 与 ui-src 源码不一致，请运行 cd ui-src && npm run build")

    def test_panel_freshness_detects_source_change_and_ignores_mtime(self) -> None:
        """源码内容变化必须判定为过期；仅修改时间变化（如 git 检出）不得误报。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "ui-src").mkdir()
            (root / "mcp" / "panel").mkdir(parents=True)
            (root / "plugin.json").write_text('{"version": "9.9.9"}', encoding="utf-8")
            for rel in PANEL_HASH_SOURCES:
                (root / rel).write_text(f"// {rel}\r\n", encoding="utf-8")
            digest = compute_panel_src_hash(root)
            panel = root / "mcp" / "panel" / "panel.html"
            panel.write_text(f"<html><!-- agy-pilot-src-hash:{digest} --></html>", encoding="utf-8")

            # 源码比面板“更新”但内容未变：仍判定为最新
            future = time.time() + 3600
            os.utime(root / "ui-src" / "app.js", (future, future))
            self.assertTrue(check_panel_freshness(root)["fresh"])

            # 版本号变化：判定为过期
            (root / "plugin.json").write_text('{"version": "9.9.10"}', encoding="utf-8")
            self.assertFalse(check_panel_freshness(root)["fresh"])
            (root / "plugin.json").write_text('{"version": "9.9.9"}', encoding="utf-8")

            # 源码内容变化：判定为过期
            (root / "ui-src" / "styles.css").write_text("body{}\n", encoding="utf-8")
            self.assertFalse(check_panel_freshness(root)["fresh"])

    def test_version_single_source_consistency(self) -> None:
        """MCP 服务端版本与面板显示版本必须与 plugin.json 一致，且无未替换占位符。"""
        version = read_plugin_version(PLUGIN_ROOT)
        self.assertNotEqual(version, "0.0.0")
        # 按文件路径加载，避免与第三方同名 mcp 包冲突
        import importlib.util  # noqa: PLC0415

        spec = importlib.util.spec_from_file_location(
            "agy_pilot_mcp_server", PLUGIN_ROOT / "mcp" / "server.py"
        )
        server_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(server_mod)  # type: ignore[union-attr]

        self.assertEqual(server_mod.SERVER_INFO["version"], version)
        panel = (PLUGIN_ROOT / "mcp" / "panel" / "panel.html").read_text(encoding="utf-8")
        self.assertIn(f"v{version}", panel)
        self.assertNotIn("__AGY_PILOT_VERSION__", panel)
        ui_pkg = json.loads((PLUGIN_ROOT / "ui-src" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(ui_pkg["version"], version)


if __name__ == "__main__":
    unittest.main()
