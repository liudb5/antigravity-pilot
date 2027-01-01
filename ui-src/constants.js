// 控制面板展示常量与纯格式化/分段控件同步工具。

export const ROUTING_MODE_DESC = {
  auto: '结合任务风险、用户指令和模块依赖在 L0–L4 之间选择。',
  plan_first: '修改源码前默认进入 Plan 审批锁，经你明确同意后再动手改代码。',
  guard_only: '保留原生对话节奏，仅运行隐私、外传、高危命令与熔断等确定性护栏。',
};

export const MODEL_ROUTING_MODE_META = {
  off: {
    tag: '关闭',
    desc: '保持当前主模型不变，由你手动切换模型与思考力度（发前导航仍可随时参考）。',
  },
  subagent_only: {
    tag: '仅子 Agent',
    desc: '主会话模型不动；新建无指定模型的子 Agent 时自动按子任务难度分派低/中/高/极高档。',
  },
  pilot_deep: {
    tag: '按需升档',
    desc: '不操控桌面 UI：遇到复杂或疑难文本任务时，按需通过单次高档子任务完成推理（Free 全档 Helium；Pro/Ultra 极高升 Neon）。',
  },
  desktop_draft: {
    tag: '桌面草稿(兼容)',
    desc: '兼容旧配置：仅在发送前按草稿预选桌面主模型，提交后不自动重排。可随时切换到下方 4 档之一。',
  },
  desktop_auto: {
    tag: 'macOS 桌面全自动',
    desc: 'macOS 专属：发送前预选 + 提交时自动切换到方案 A1 目标主模型与思考力度（Free 全档 Helium；Pro/Ultra 极高升 Neon）。',
  },
};

export const BREAKER_MODE_DESC = {
  force_ask: '连续失败达阈值后，下次写操作强制弹窗确认，点击允许即当场解锁继续当前回合。',
  deny: '连续失败达阈值后严格锁定写操作，需回复「解除熔断」或在控制面板解锁。',
  off: '关闭连续失败熔断保护，不再对写操作施加失败计数门禁。',
};

export const ACTION_META = {
  deny: { label: '硬拦截', cls: 'pill-danger', group: 'block' },
  force_ask: { label: '强制确认', cls: 'pill-warn', group: 'block' },
  ask: { label: '边界确认', cls: 'pill-warn', group: 'block' },
  redact_output: { label: '输出脱敏', cls: 'pill-warn', group: 'block' },
  continue: { label: '自动重试', cls: 'pill-ok', group: 'retry' },
  circuit_breaker: { label: '熔断触发', cls: 'pill-danger', group: 'breaker' },
  breaker_unlocked: { label: '弹窗解锁', cls: 'pill-ok', group: 'breaker' },
};

export const UNGROUPED_PROJECT = '__ungrouped__';

export function formatRelativeTime(tsSeconds) {
  if (!tsSeconds || Number.isNaN(Number(tsSeconds))) return '刚刚';
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000 - Number(tsSeconds)));
  if (diffSec < 60) return '刚刚';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

export function formatAuditTime(isoStr) {
  if (!isoStr) return '';
  const dt = new Date(isoStr);
  if (Number.isNaN(dt.getTime())) return String(isoStr).slice(11, 19);
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  return `${(num / 1024).toFixed(1)} KB`;
}

export function formatCompactTokens(num) {
  const n = Number(num) || 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

export function syncSegmentValue(containerId, value) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const valStr = String(value || '');
  container.dataset.value = valStr;
  for (const btn of container.querySelectorAll('button[data-value]')) {
    const active = btn.dataset.value === valStr;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-checked', active ? 'true' : 'false');
  }
}
