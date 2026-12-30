<#
.SYNOPSIS
AGY Pilot Windows 安装与卸载脚本（绝不修改 config.json）
#>
param(
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..")
$PluginsDir = Join-Path $HOME ".gemini\config\plugins"
$TargetDir = Join-Path $PluginsDir "agy-pilot"
$LegacyRule = Join-Path $HOME ".gemini\config\rules\multi-agent-orchestration.md"
$LegacySkill = Join-Path $HOME ".gemini\config\skills\multi-agent-dispatch"
$LegacyAgentsDir = Join-Path $HOME ".gemini\config\agents"

if ($Uninstall) {
  if (Test-Path $TargetDir) {
    Remove-Item -Recurse -Force $TargetDir
    Write-Host "[完成] 已移除插件目录: $TargetDir"
  } else {
    Write-Host "[提示] 未发现已安装的插件目录: $TargetDir"
  }
  exit 0
}

New-Item -ItemType Directory -Force -Path $PluginsDir | Out-Null
if (Test-Path $TargetDir) {
  Remove-Item -Recurse -Force $TargetDir
}
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

foreach ($file in @("plugin.json", "hooks.json", "mcp_config.json", "README.md", "README.en.md", "CHANGELOG.md", "LICENSE")) {
  Copy-Item (Join-Path $RepoRoot $file) -Destination $TargetDir -Force
}

foreach ($dir in @("docs", "assets", "rules", "agents", "skills", "core", "hooks", "mcp", "sidecars")) {
  Copy-Item (Join-Path $RepoRoot $dir) -Destination $TargetDir -Recurse -Force
}

$ScriptsTarget = Join-Path $TargetDir "scripts"
$AdvisorTarget = Join-Path $TargetDir "advisor"
New-Item -ItemType Directory -Force -Path $AdvisorTarget | Out-Null
foreach ($file in @("__init__.py", "advisor.py", "catalog.json")) {
  Copy-Item (Join-Path $RepoRoot "advisor/$file") -Destination $AdvisorTarget -Force
}
New-Item -ItemType Directory -Force -Path $ScriptsTarget | Out-Null
Copy-Item (Join-Path $RepoRoot "scripts\pilot_cli.py") -Destination $ScriptsTarget -Force

Get-ChildItem -Path $TargetDir -Filter "__pycache__" -Directory -Recurse -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force

# 若本机仅有 python 而无 python3，自动适配安装副本中的命令入口
$hasPython3 = $false
try {
  & python3 --version *> $null
  if ($LASTEXITCODE -eq 0) { $hasPython3 = $true }
} catch {}

if (-not $hasPython3) {
  $hasPython = $false
  try {
    & python --version *> $null
    if ($LASTEXITCODE -eq 0) { $hasPython = $true }
  } catch {}
  if ($hasPython) {
    foreach ($cfgName in @("hooks.json", "mcp_config.json")) {
      $cfgPath = Join-Path $TargetDir $cfgName
      if (Test-Path $cfgPath) {
        $raw = Get-Content -Path $cfgPath -Raw -Encoding UTF8
        $patched = $raw.Replace('"python3 ', '"python ').Replace('"python3"', '"python"')
        [System.IO.File]::WriteAllText($cfgPath, $patched, [System.Text.UTF8Encoding]::new($false))
      }
    }
    Write-Host "[提示] 未检测到 python3，已自动将安装副本中的 hooks.json 与 mcp_config.json 入口切换为 python。"
  } else {
    Write-Warning "未检测到 python3 或 python，请先安装 Python 3.8+ 并加入 PATH。"
  }
}

Write-Host "[完成] 已安装 AGY Pilot 到: $TargetDir"

$conflicts = @()
if (Test-Path $LegacyRule) { $conflicts += $LegacyRule }
if (Test-Path $LegacySkill) { $conflicts += $LegacySkill }
foreach ($agentName in @("architect", "debugger", "explorer", "implementer", "reviewer", "scout")) {
  $agentPath = Join-Path $LegacyAgentsDir "$agentName.md"
  if (Test-Path $agentPath) { $conflicts += $agentPath }
}

if ($conflicts.Count -gt 0) {
  Write-Host ""
  Write-Host "[提示] 检测到以下本机全局自定义配置可能与 AGY Pilot 内置规则/Skill/Agent 重叠："
  foreach ($item in $conflicts) {
    Write-Host "  - $item"
  }
  Write-Host "AGY Pilot 已内置对应的 pilot-* 专家与路由规范，建议按需手动备份并清理上述旧配置以免重复。"
}

Write-Host ""
Write-Host "下一步："
Write-Host "  1. 运行离线隐私自检: python `"$TargetDir\scripts\pilot_cli.py`" --privacy-audit"
Write-Host "  2. 重载 Antigravity，在右侧栏 '+' 菜单选择「AGY Pilot」打开控制面板。"
