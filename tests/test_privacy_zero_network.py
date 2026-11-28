"""AGY Pilot 零外联静态红线测试：确保全项目无任何网络通信代码。"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))

from hooks.privacy_scanner import run_privacy_audit, scan_python_tree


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
        """验证预打包的 panel.html 不滞后于 ui-src 源码。"""
        panel_mtime = (PLUGIN_ROOT / "mcp" / "panel" / "panel.html").stat().st_mtime
        for rel in ("ui-src/app.js", "ui-src/index.html", "ui-src/styles.css"):
            src_mtime = (PLUGIN_ROOT / rel).stat().st_mtime
            self.assertLessEqual(src_mtime, panel_mtime, f"{rel} 比 panel.html 更新，请重新构建")


if __name__ == "__main__":
    unittest.main()
