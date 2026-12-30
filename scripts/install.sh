#!/usr/bin/env bash
set -euo pipefail

# AGY Pilot macOS / Linux 安装与卸载脚本（绝不修改 ~/.gemini/config/config.json）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PLUGINS_DIR="${HOME}/.gemini/config/plugins"
TARGET_DIR="${PLUGINS_DIR}/agy-pilot"
LEGACY_RULE="${HOME}/.gemini/config/rules/multi-agent-orchestration.md"
LEGACY_SKILL="${HOME}/.gemini/config/skills/multi-agent-dispatch"
LEGACY_AGENTS_DIR="${HOME}/.gemini/config/agents"

usage() {
  cat <<EOF
用法: $0 [--link | --uninstall]

选项:
  (默认)       复制运行时插件文件到 ~/.gemini/config/plugins/agy-pilot
  --link       创建开发软链接到仓库目录（适合本地二次开发实时生效）
  --uninstall  从 ~/.gemini/config/plugins/agy-pilot 移除插件
EOF
}

check_legacy_conflicts() {
  local found=0
  local conflicts=()

  if [ -e "${LEGACY_RULE}" ]; then
    conflicts+=("${LEGACY_RULE}")
    found=1
  fi
  if [ -e "${LEGACY_SKILL}" ]; then
    conflicts+=("${LEGACY_SKILL}")
    found=1
  fi
  for agent_name in architect debugger explorer implementer reviewer scout; do
    if [ -e "${LEGACY_AGENTS_DIR}/${agent_name}.md" ]; then
      conflicts+=("${LEGACY_AGENTS_DIR}/${agent_name}.md")
      found=1
    fi
  done

  if [ "${found}" -eq 1 ]; then
    echo ""
    echo "[提示] 检测到以下本机全局自定义配置可能与 AGY Pilot 内置规则/Skill/Agent 重叠："
    for item in "${conflicts[@]}"; do
      echo "  - ${item}"
    done
    echo "AGY Pilot 已内置对应的 pilot-* 专家与路由规范，建议按需手动备份并清理上述旧配置，避免上下文重复注入。"
  fi
}

MODE="copy"
if [ "${#}" -gt 0 ]; then
  case "$1" in
    --link) MODE="link" ;;
    --uninstall) MODE="uninstall" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
fi

if [ "${MODE}" = "uninstall" ]; then
  if [ -L "${TARGET_DIR}" ] || [ -d "${TARGET_DIR}" ]; then
    rm -rf "${TARGET_DIR}"
    echo "[完成] 已移除插件目录: ${TARGET_DIR}"
  else
    echo "[提示] 未发现已安装的插件目录: ${TARGET_DIR}"
  fi
  echo "[提示] 本地会话与配置数据保留在 ~/.gemini/antigravity/plugin_data/agy-pilot（如不需要可手动删除）。"
  exit 0
fi

mkdir -p "${PLUGINS_DIR}"

if [ -L "${TARGET_DIR}" ] || [ -e "${TARGET_DIR}" ]; then
  rm -rf "${TARGET_DIR}"
fi

if [ "${MODE}" = "link" ]; then
  ln -s "${REPO_ROOT}" "${TARGET_DIR}"
  echo "[完成] 已创建开发软链接: ${TARGET_DIR} -> ${REPO_ROOT}"
else
  mkdir -p "${TARGET_DIR}"
  cp "${REPO_ROOT}/plugin.json" "${REPO_ROOT}/hooks.json" "${REPO_ROOT}/mcp_config.json" "${REPO_ROOT}/README.md" "${REPO_ROOT}/README.en.md" "${REPO_ROOT}/CHANGELOG.md" "${REPO_ROOT}/LICENSE" "${TARGET_DIR}/"
  cp -R "${REPO_ROOT}/docs" "${REPO_ROOT}/assets" "${REPO_ROOT}/rules" "${REPO_ROOT}/agents" "${REPO_ROOT}/skills" "${REPO_ROOT}/core" "${REPO_ROOT}/hooks" "${REPO_ROOT}/mcp" "${REPO_ROOT}/sidecars" "${TARGET_DIR}/"
  mkdir -p "${TARGET_DIR}/scripts"
  mkdir -p "${TARGET_DIR}/advisor"
  cp "${REPO_ROOT}/advisor/__init__.py" "${REPO_ROOT}/advisor/advisor.py" "${REPO_ROOT}/advisor/catalog.json" "${TARGET_DIR}/advisor/"
  cp "${REPO_ROOT}/scripts/pilot_cli.py" "${TARGET_DIR}/scripts/"
  find "${TARGET_DIR}" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
  echo "[完成] 已安装运行时文件到: ${TARGET_DIR}"
fi

check_legacy_conflicts
echo ""
echo "下一步："
echo "  1. 运行离线隐私自检: python3 \"${TARGET_DIR}/scripts/pilot_cli.py\" --privacy-audit"
echo "  2. 重载或打开 Antigravity，在右侧栏 '+' 菜单选择「AGY Pilot」即可打开控制面板。"
