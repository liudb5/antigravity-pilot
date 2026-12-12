#!/usr/bin/env bash
set -euo pipefail

# 打包干净的团队离线分发包（排除 .git、node_modules、tests 与 __pycache__）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "${REPO_ROOT}/plugin.json")"
DIST_DIR="${REPO_ROOT}/dist"
STAGE_DIR="$(mktemp -d)"
ZIP_NAME="agy-pilot-v${VERSION}.zip"

cleanup() {
  rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

mkdir -p "${DIST_DIR}"

# 打包前强制校验前端单文件产物是否最新（比对源码哈希戳，不依赖文件修改时间）
python3 - "${REPO_ROOT}" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root))
from hooks.privacy_scanner import check_panel_freshness

panel = root / "mcp" / "panel" / "panel.html"
if not panel.is_file():
    sys.stderr.write("错误: 缺少 mcp/panel/panel.html，请先运行 cd ui-src && npm run build\n")
    sys.exit(1)

status = check_panel_freshness(root)
if status["checked"] and not status["fresh"]:
    sys.stderr.write("错误: mcp/panel/panel.html 与 ui-src 源码或 plugin.json 版本不一致，请先运行 cd ui-src && npm run build\n")
    sys.exit(1)
PY

cp "${REPO_ROOT}/plugin.json" "${REPO_ROOT}/hooks.json" "${REPO_ROOT}/mcp_config.json" "${REPO_ROOT}/README.md" "${STAGE_DIR}/"
cp -R "${REPO_ROOT}/assets" "${REPO_ROOT}/rules" "${REPO_ROOT}/agents" "${REPO_ROOT}/skills" "${REPO_ROOT}/core" "${REPO_ROOT}/hooks" "${REPO_ROOT}/mcp" "${STAGE_DIR}/"
mkdir -p "${STAGE_DIR}/scripts"
cp "${REPO_ROOT}/scripts/pilot_cli.py" "${REPO_ROOT}/scripts/install.sh" "${REPO_ROOT}/scripts/install.ps1" "${STAGE_DIR}/scripts/"

find "${STAGE_DIR}" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
find "${STAGE_DIR}" -name ".DS_Store" -type f -delete 2>/dev/null || true

rm -f "${DIST_DIR}/${ZIP_NAME}"
(cd "${STAGE_DIR}" && zip -r -q "${DIST_DIR}/${ZIP_NAME}" .)

if command -v shasum >/dev/null 2>&1; then
  (cd "${DIST_DIR}" && shasum -a 256 "${ZIP_NAME}" > SHA256SUMS.txt)
elif command -v sha256sum >/dev/null 2>&1; then
  (cd "${DIST_DIR}" && sha256sum "${ZIP_NAME}" > SHA256SUMS.txt)
fi

echo "[完成] 已生成离线分发包: ${DIST_DIR}/${ZIP_NAME}"
cat "${DIST_DIR}/SHA256SUMS.txt" 2>/dev/null || true
