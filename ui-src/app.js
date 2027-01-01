import {
  bindDelivery,
  renderDelivery,
  confirmAction,
  sessionCompactLabel,
} from './delivery.js';
import {
  BREAKER_MODE_DESC,
  ROUTING_MODE_DESC,
  formatRelativeTime,
  syncSegmentValue,
} from './constants.js';
import { createSessionGuide } from './session_guide.js';
import {
  renderAuditLogs,
  renderModelRoutingControl,
  renderPrivacy,
  renderSessions,
  renderTagList,
  renderTaskNavigatorResult,
  renderWeeklyAudit,
} from './views.js';
import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

// 版本号由 build.mjs 从 plugin.json 注入（esbuild define），避免多处硬编码漂移
/* global __AGY_PILOT_VERSION__ */
const app = new App({ name: 'AGY Pilot', version: __AGY_PILOT_VERSION__ }, {});

let currentDashboard = null;
let currentAuditFilter = 'all';
let currentProjectFilter = 'all';
let currentWeeklyAuditMarkdown = '';
let currentNavAdvice = null;
let navReqSeq = 0;
let toastTimer = null;
let receivedInitialResult = false;
let configReqSeq = 0;

const stepperDebounceTimers = new Map();
const chipCopyTimers = new WeakMap();

function showToast(text, isError = false) {
  const el = document.getElementById('toast-bar');
  if (!el) return;
  el.textContent = text;
  el.classList.toggle('is-error', Boolean(isError));
  el.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

const sessionGuide = createSessionGuide({ app, showToast });

function switchTab(targetTab) {
  if (targetTab !== 'home') sessionGuide.leave();
  document.querySelectorAll('.tab-btn').forEach((b) => {
    const active = b.dataset.tab === targetTab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('.tab-content').forEach((c) => {
    c.classList.toggle('active', c.id === `tab-${targetTab}`);
  });
}

function setTaskNavigatorResult(advice) {
  currentNavAdvice = advice || null;
  renderTaskNavigatorResult(advice);
}

const sessionViewCtx = {
  getProjectFilter: () => currentProjectFilter,
  setProjectFilter: (next) => {
    currentProjectFilter = next;
  },
  rerenderSessions: () => {
    renderSessions(
      currentDashboard?.sessions || [],
      currentDashboard?.activeConversationId || null,
      sessionViewCtx
    );
  },
  onExportHandoff: (rawId) => exportSessionHandoff(rawId),
  onUnlock: (rawId) =>
    callServer('pilot_reset_session', {
      action: 'unlock_sessions',
      conversationId: rawId,
    }),
  onSwitchTab: switchTab,
  onClearSession: (rawId) =>
    callServer('pilot_reset_session', {
      action: 'clear_session',
      conversationId: rawId,
    }),
};

function renderDashboard(data, { showActionToast = true } = {}) {
  if (!data || !data.config) return;
  const { actionResult, ...cleanSnapshot } = data;
  currentDashboard = cleanSnapshot;
  const cfg = data.config;

  const verEl = document.getElementById('app-version');
  if (verEl && data.version) verEl.textContent = `v${data.version}`;

  const routingMode = cfg.routingMode || 'auto';
  syncSegmentValue('cfg-routingMode', routingMode);
  const descEl = document.getElementById('desc-routingMode');
  if (descEl) descEl.textContent = ROUTING_MODE_DESC[routingMode] || ROUTING_MODE_DESC.auto;

  syncSegmentValue('cfg-accountTier', cfg.accountTier || 'free');
  renderModelRoutingControl(cfg, data.desktopStatus);
  syncSegmentValue('cfg-routingBadgeMode', cfg.routingBadgeMode || 'non_trivial');
  syncSegmentValue('cfg-hookNoticeMode', cfg.hookNoticeMode || 'all');
  const breakerMode = cfg.circuitBreakerMode || 'force_ask';
  syncSegmentValue('cfg-circuitBreakerMode', breakerMode);
  const breakerDescEl = document.getElementById('desc-circuitBreakerMode');
  if (breakerDescEl) {
    breakerDescEl.textContent = BREAKER_MODE_DESC[breakerMode] || BREAKER_MODE_DESC.force_ask;
  }
  syncSegmentValue('cfg-privacyGuardMode', cfg.privacyGuardMode || 'deny');
  syncSegmentValue('cfg-outboundNetworkGuard', cfg.outboundNetworkGuard || 'force_ask');
  syncSegmentValue('cfg-dangerousCommandGuard', cfg.dangerousCommandGuard || 'force_ask');

  for (const [key, defaultTrue] of [
    ['nextPromptPredictions', false],
    ['quotaSaverMode', false],
    ['preferBuiltinSubagents', true],
    ['planApprovalGuard', false],
    ['deliveryTestGate', false],
    ['prePlanReview', false],
    ['postPlanBlindReview', false],
    ['outputRedactionGuard', true],
  ]) {
    const el = document.getElementById(`cfg-${key}`);
    if (el) el.checked = defaultTrue ? cfg[key] !== false : Boolean(cfg[key]);
  }

  const retriesEl = document.getElementById('cfg-maxRetries');
  if (retriesEl) retriesEl.value = String(cfg.maxRetries ?? 3);
  const breakerEl = document.getElementById('cfg-circuitBreakerThreshold');
  if (breakerEl) breakerEl.value = String(cfg.circuitBreakerThreshold ?? 3);
  const cmdEl = document.getElementById('cfg-deliveryTestCmd');
  if (cmdEl) cmdEl.value = cfg.deliveryTestCmd || '';

  document.getElementById('cfg-auditRetentionDays').value = cfg.auditRetentionDays ?? 7;
  document.getElementById('cfg-requiredChecks').value = (cfg.requiredChecks || []).join('\n');
  renderDelivery(data, formatRelativeTime);
  syncSegmentValue('cfg-sessionMode', cfg.sessionMode);
  sessionGuide.render(data);

  const allowlist = cfg.sensitivePathAllowlist || [];
  const denylist = cfg.sensitivePathPatterns || [];
  const onRemove = (configKey, item) => updateListRule(configKey, 'remove', item);
  renderTagList('allowlist-tags', allowlist, 'sensitivePathAllowlist', { onRemove });
  renderTagList('denylist-tags', denylist, 'sensitivePathPatterns', { onRemove });

  const rulesMeta = document.getElementById('rules-count-meta');
  if (rulesMeta) {
    rulesMeta.textContent = `${denylist.length} 条拦截 · ${allowlist.length} 条白名单`;
  }

  const stats = data.stats || {};
  const lockedCount = Number(stats.lockedSessions ?? 0);
  document.getElementById('stat-blocked').textContent = String(stats.blockedCount ?? 0);
  document.getElementById('stat-retry').textContent = String(stats.retryCount ?? 0);
  document.getElementById('stat-breaker').textContent = String(stats.breakerCount ?? 0);
  document.getElementById('stat-locked').textContent = String(lockedCount);

  document.getElementById('kpi-locked-tile')?.classList.toggle('has-alert', lockedCount > 0);
  const banner = document.getElementById('lock-alert-banner');
  if (banner) {
    banner.classList.toggle('hidden', lockedCount <= 0);
    const titleEl = document.getElementById('lock-alert-title');
    if (titleEl) titleEl.textContent = `当前有 ${lockedCount} 个会话处于写锁保护`;
  }

  const learnBanner = document.getElementById('learn-alert-banner');
  if (learnBanner) {
    const activeSess = (data.sessions || []).find(
      (s) => s.conversationId === data.activeConversationId
    );
    const showLearn = Boolean(activeSess && activeSess.learnSuggested);
    learnBanner.classList.toggle('hidden', !showLearn);
    learnBanner.dataset.convId = showLearn ? String(activeSess.conversationId || '') : '';
  }

  renderSessions(data.sessions || [], data.activeConversationId || null, sessionViewCtx);
  renderAuditLogs(data.auditLogs || [], currentAuditFilter);
  renderPrivacy(data.privacy);

  if (showActionToast && actionResult) {
    showToast(actionResult);
  }
}

async function analyzeTaskNavigation() {
  const input = document.getElementById('nav-task-input');
  const statusEl = document.getElementById('nav-status');
  const btn = document.getElementById('nav-analyze-btn');
  const draft = (input?.value || '').trim();
  if (!draft) {
    setTaskNavigatorResult(null);
    if (statusEl) statusEl.textContent = '请先输入准备发送的任务描述。';
    return;
  }
  const seq = ++navReqSeq;
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.textContent = '正在本地分析推荐命令与模型档位…';
  try {
    const args = { draft };
    if (currentDashboard?.activeConversationId) {
      args.conversationId = currentDashboard.activeConversationId;
    }
    const res = await app.callServerTool({ name: 'pilot_advise_task', arguments: args });
    if (seq !== navReqSeq) return;
    if (res?.isError || !res?.structuredContent) {
      setTaskNavigatorResult(null);
      if (statusEl) statusEl.textContent = res?.content?.[0]?.text || '分析失败，请精简文本后重试。';
      return;
    }
    setTaskNavigatorResult(res.structuredContent);
  } catch (err) {
    if (seq === navReqSeq) {
      setTaskNavigatorResult(null);
      if (statusEl) statusEl.textContent = `分析失败: ${err?.message || err}`;
    }
  } finally {
    if (seq === navReqSeq && btn) btn.disabled = false;
  }
}

async function callServer(name, args = {}, { expectedConfigSeq = null } = {}) {
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (expectedConfigSeq !== null && expectedConfigSeq !== configReqSeq) {
      return false;
    }
    if (res?.isError) {
      const errText = res.content?.[0]?.text || '参数或执行被拒绝';
      showToast(`操作失败: ${errText}`, true);
      if (currentDashboard) renderDashboard(currentDashboard, { showActionToast: false });
      return false;
    }
    if (res?.structuredContent) {
      if (name === 'pilot_check_privacy') {
        renderPrivacy(res.structuredContent);
        showToast(
          res.structuredContent.passed
            ? '离线零外联自检通过（0 网络库 / 0 外部 URL）'
            : '离线自检发现异常项',
          !res.structuredContent.passed
        );
      } else {
        // 仅应用内主动刷新才保留打开时绑定的主会话上下文；新的 ontoolresult 一律整页覆盖
        const data = res.structuredContent;
        const { activeConversationId: id, panelBinding, sessions } = currentDashboard || {};
        const turn = (rows) => rows?.find((s) => s.conversationId === id)?.sessionAdvice?.turnKey;
        if (panelBinding && id && !data.activeConversationId && turn(sessions) && turn(sessions) === turn(data.sessions)) {
          renderDashboard({ ...data, activeConversationId: id, panelBinding });
        } else {
          renderDashboard(data);
        }
      }
    }
    return true;
  } catch (err) {
    if (expectedConfigSeq !== null && expectedConfigSeq !== configReqSeq) {
      return false;
    }
    showToast(`操作失败: ${err?.message || err}`, true);
    if (currentDashboard) renderDashboard(currentDashboard, { showActionToast: false });
    return false;
  }
}

async function updateConfig(patch, toastMessage = '配置已保存到本地') {
  const reqSeq = ++configReqSeq;
  const ok = await callServer('pilot_update_config', { patch }, { expectedConfigSeq: reqSeq });
  if (ok && toastMessage) {
    showToast(toastMessage);
  }
  return ok;
}

// 列表规则增删：服务端持锁按最新落盘内容执行单条操作，前端再串行排队作为双保险，
// 避免连续操作基于同一份旧列表整表提交而互相覆盖。
let listOpQueue = Promise.resolve();

function updateListRule(configKey, op, value, toastMessage = '配置已保存到本地') {
  const run = async () => {
    const reqSeq = ++configReqSeq;
    const ok = await callServer(
      'pilot_update_config',
      { listOp: { key: configKey, op, value } },
      { expectedConfigSeq: reqSeq }
    );
    if (ok && toastMessage) showToast(toastMessage);
    return ok;
  };
  const task = listOpQueue.then(run, run);
  listOpQueue = task.catch(() => false);
  return task;
}

async function syncContextHint(text, label = 'AGY Pilot 状态同步') {
  const caps = app.getHostCapabilities?.();
  if (!caps?.updateModelContext) return;
  const brief = String(text || '').trim().slice(0, 120);
  try {
    await app.updateModelContext({
      content: [
        {
          type: 'text',
          text,
          _meta: {
            'com.google.antigravity/ui': {
              label,
              description: brief,
            },
          },
        },
      ],
    });
  } catch {
    // 忽略 global 等无对话上下文的视图
  }
}

async function commitNumericField(inputEl, configKey, min, max) {
  const raw = (inputEl?.value || '').trim();
  const isStrictInt = /^\d+$/.test(raw);
  const parsed = isStrictInt ? Number.parseInt(raw, 10) : Number.NaN;
  if (!isStrictInt || Number.isNaN(parsed) || parsed < min || parsed > max) {
    showToast(`请输入 ${min}–${max} 之间的整数`, true);
    if (currentDashboard?.config) {
      inputEl.value = String(currentDashboard.config[configKey] ?? min);
    }
    return;
  }
  if (currentDashboard?.config && currentDashboard.config[configKey] === parsed) {
    inputEl.value = String(parsed);
    return;
  }
  await updateConfig({ [configKey]: parsed });
}

async function runWeeklyAudit(triggerBtn) {
  triggerBtn?.classList.add('busy');
  try {
    const res = await app.callServerTool({ name: 'pilot_weekly_audit', arguments: { days: 7, top: 5 } });
    if (res?.isError) {
      const errText = res.content?.[0]?.text || '离线体检失败';
      showToast(`体检失败: ${errText}`, true);
      return;
    }
    if (res?.structuredContent) {
      const markdown = renderWeeklyAudit(res.structuredContent);
      if (markdown !== null) currentWeeklyAuditMarkdown = markdown;
      showToast('本地离线会话体检完成，可复制周报用于 /learn 复盘');
    }
  } catch (err) {
    showToast(`体检失败: ${err?.message || err}`, true);
  } finally {
    triggerBtn?.classList.remove('busy');
  }
}

async function runPrivacyCheck(triggerBtn) {
  triggerBtn?.classList.add('busy');
  try {
    await callServer('pilot_check_privacy');
  } finally {
    triggerBtn?.classList.remove('busy');
  }
}

async function exportSessionHandoff(conversationId) {
  try {
    const res = await app.callServerTool({
      name: 'pilot_export_handoff',
      arguments: conversationId ? { conversationId } : {},
    });
    if (res?.isError) {
      const errText = res.content?.[0]?.text || '导出失败';
      showToast(`导出交接卡失败: ${errText}`, true);
      return;
    }
    const markdown = res?.structuredContent?.markdown || res?.content?.[0]?.text || '';
    const targetId = res?.structuredContent?.conversationId || conversationId || '';
    const matchedSess = (currentDashboard?.sessions || []).find((s) => s.conversationId === targetId);
    const convLabel = matchedSess ? sessionCompactLabel(matchedSess) : (targetId || '当前会话');
    const box = document.getElementById('handoff-preview-box');
    const titleEl = document.getElementById('handoff-preview-title');
    const textEl = document.getElementById('handoff-preview-text');
    if (titleEl) titleEl.textContent = `结构化交接卡 · ${convLabel}`;
    if (textEl) textEl.textContent = markdown;
    box?.classList.remove('hidden');

    if (markdown) {
      try {
        await navigator.clipboard.writeText(markdown);
        showToast('已导出并复制交接卡，可直接粘贴到新会话续接');
      } catch {
        showToast('已生成交接卡预览，可点击上方按钮手动复制');
      }
    }
  } catch (err) {
    showToast(`导出交接卡失败: ${err?.message || err}`, true);
  }
}

function bindEvents() {
  bindDelivery(app, showToast, switchTab, () => callServer('pilot_get_dashboard'), updateConfig);
  document.querySelector('.nav-segment').addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    const tabs = [...document.querySelectorAll('.tab-btn')];
    const index = tabs.indexOf(document.activeElement);
    if (index < 0) return;
    event.preventDefault();
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 :
      (index + (event.key === 'ArrowLeft' ? -1 : 1) + tabs.length) % tabs.length;
    tabs[next].focus();
    switchTab(tabs[next].dataset.tab);
  });
  // 主导航 Tab
  for (const btn of document.querySelectorAll('.tab-btn')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }

  // 点击顶部“锁定会话” KPI 直达会话卡片
  document.getElementById('kpi-locked-tile')?.addEventListener('click', () => {
    switchTab('sessions');
    document.getElementById('sessions-card')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  });

  // 所有分段控制器（路由策略、档位、三大护栏、徽章与 Hook 提示）
  for (const group of document.querySelectorAll('[data-config-key]')) {
    const key = group.dataset.configKey;
    group.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-value]');
      if (!btn || !key) return;
      const nextVal = btn.dataset.value;
      if (group.dataset.value === nextVal) return;
      syncSegmentValue(group.id, nextVal);
      if (key === 'routingMode') {
        const descEl = document.getElementById('desc-routingMode');
        if (descEl) descEl.textContent = ROUTING_MODE_DESC[nextVal] || '';
      } else if (key === 'circuitBreakerMode') {
        const descEl = document.getElementById('desc-circuitBreakerMode');
        if (descEl) descEl.textContent = BREAKER_MODE_DESC[nextVal] || '';
      } else if (key === 'modelRoutingMode') {
        renderModelRoutingControl({ ...(currentDashboard?.config || {}), modelRoutingMode: nextVal }, currentDashboard?.desktopStatus);
      }
      updateConfig({ [key]: nextVal });
    });
  }

  // 步进器按钮与输入框校验（快速连点使用 180ms 防抖合并请求）
  const retriesEl = document.getElementById('cfg-maxRetries');
  const breakerEl = document.getElementById('cfg-circuitBreakerThreshold');

  retriesEl?.addEventListener('change', () => {
    clearTimeout(stepperDebounceTimers.get('maxRetries'));
    commitNumericField(retriesEl, 'maxRetries', 0, 50);
  });
  breakerEl?.addEventListener('change', () => {
    clearTimeout(stepperDebounceTimers.get('circuitBreakerThreshold'));
    commitNumericField(breakerEl, 'circuitBreakerThreshold', 1, 20);
  });

  for (const stepBtn of document.querySelectorAll('.stepper-btn')) {
    stepBtn.addEventListener('click', () => {
      const targetId = stepBtn.dataset.stepTarget;
      const delta = Number(stepBtn.dataset.step || 0);
      const input = document.getElementById(targetId);
      if (!input) return;
      const min = Number(input.min || 0);
      const max = Number(input.max || 50);
      const cur = /^\d+$/.test(input.value.trim()) ? Number.parseInt(input.value.trim(), 10) : min;
      const next = Math.max(min, Math.min(max, cur + delta));
      input.value = String(next);
      const key = targetId === 'cfg-maxRetries' ? 'maxRetries' : 'circuitBreakerThreshold';
      clearTimeout(stepperDebounceTimers.get(key));
      const timer = setTimeout(() => {
        stepperDebounceTimers.delete(key);
        commitNumericField(input, key, min, max);
      }, 180);
      stepperDebounceTimers.set(key, timer);
    });
  }

  // 核心布尔开关
  const toggleBindings = [
    { key: 'planApprovalGuard' },
    { key: 'deliveryTestGate' },
    {
      key: 'preferBuiltinSubagents',
      toast: ['已允许按需派发自定义子 Agent', '已开启内置 1× 子 Agent 优先'],
    },
    {
      key: 'prePlanReview',
      toast: ['已关闭写前计划冷审', '已开启写前计划冷审（1× research）'],
    },
    {
      key: 'postPlanBlindReview',
      toast: ['已关闭完工独立盲审', '已开启完工独立盲审（Plan-vs-Diff）'],
    },
    {
      key: 'outputRedactionGuard',
      toast: ['已关闭命令输出凭据脱敏', '已开启命令输出凭据脱敏'],
    },
    {
      key: 'nextPromptPredictions',
      toast: ['已关闭下一条消息预测', '已开启下一条消息预测'],
      hintLabel: 'AGY Pilot · 下一条预测',
      hint: [
        '[AGY Pilot 下一条消息预测] 用户已在控制面板关闭此功能：请停止在回复末尾附加下一条消息建议。',
        '[AGY Pilot 下一条消息预测] 用户已在控制面板开启此功能：请在每次正式回复末尾附加 2–3 条编号（1/2/3）的下一条消息建议。',
      ],
    },
    {
      key: 'quotaSaverMode',
      toast: ['已关闭省额保缓存模式', '已开启省额保缓存模式'],
      hintLabel: 'AGY Pilot · 省额保缓存',
      hint: [
        '[AGY Pilot 省额保缓存] 用户已在控制面板关闭省额保缓存模式：恢复按任务规模自动路由与按需派发子 Agent（仍优先保护长上下文 Prompt Cache）。',
        '[AGY Pilot 省额保缓存] 用户已在控制面板开启省额保缓存模式：请优先在当前单主模型会话内按需读取 Skills 完成任务以吃满 Prompt Cache，避免自动派发子 Agent。',
      ],
    },
  ];
  for (const { key, toast, hint, hintLabel } of toggleBindings) {
    document.getElementById(`cfg-${key}`)?.addEventListener('change', async (e) => {
      const enabled = Boolean(e.target.checked);
      const ok = toast
        ? await updateConfig({ [key]: enabled }, toast[Number(enabled)])
        : await updateConfig({ [key]: enabled });
      if (!ok) {
        e.target.checked = !enabled;
        return;
      }
      if (hint) await syncContextHint(hint[Number(enabled)], hintLabel);
    });
  }

  const bindInputSubmit = (inputId, btnId, onSubmit) => {
    document.getElementById(btnId)?.addEventListener('click', onSubmit);
    document.getElementById(inputId)?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        onSubmit();
      }
    });
  };

  // 自定义交付测试命令
  bindInputSubmit('cfg-deliveryTestCmd', 'btn-save-test-cmd', () => {
    const val = (document.getElementById('cfg-deliveryTestCmd')?.value || '').trim();
    if (val.includes('[已隐藏]')) return showToast('请移除敏感参数后重新保存', true);
    updateConfig({ deliveryTestCmd: val }, val ? '交付验证命令已保存' : '已恢复自动识别测试命令');
  });

  // 敏感路径白名单 / 黑名单
  const addPattern = (inputId, configKey) => {
    const input = document.getElementById(inputId);
    const val = (input?.value || '').trim();
    if (!val || !currentDashboard) return;
    const prev = currentDashboard.config[configKey] || [];
    if (prev.includes(val)) {
      showToast('该路径规则已存在');
      input.value = '';
      return;
    }
    input.value = '';
    updateListRule(configKey, 'add', val);
  };

  bindInputSubmit('input-allow-pattern', 'btn-add-allow', () =>
    addPattern('input-allow-pattern', 'sensitivePathAllowlist')
  );
  bindInputSubmit('input-deny-pattern', 'btn-add-deny', () =>
    addPattern('input-deny-pattern', 'sensitivePathPatterns')
  );

  document.getElementById('btn-reset-deny')?.addEventListener('click', () => {
    callServer('pilot_reset_session', { action: 'reset_sensitive_patterns' });
  });

  // 会话解锁与审计操作
  const unlockAll = () => confirmAction('解除全部会话锁？', '这会解除所有本地会话的熔断锁与计划审批锁。', '全部解锁',
    () => callServer('pilot_reset_session', { action: 'unlock_sessions' }));
  document.getElementById('btn-unlock-all')?.addEventListener('click', unlockAll);
  document.getElementById('btn-unlock-banner')?.addEventListener('click', unlockAll);

  // /learn 排坑沉淀提醒条
  const dismissLearn = async () => {
    const cid = document.getElementById('learn-alert-banner')?.dataset?.convId || currentDashboard?.activeConversationId || '';
    if (!cid) {
      document.getElementById('learn-alert-banner')?.classList.add('hidden');
      return;
    }
    await callServer('pilot_reset_session', { action: 'dismiss_learn', conversationId: cid });
  };
  document.getElementById('btn-copy-learn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText('/learn');
      showToast('已复制 /learn，粘贴到当前对话即可沉淀排坑经验');
    } catch {
      showToast('请在当前对话直接输入 /learn');
    }
    await dismissLearn();
  });
  document.getElementById('btn-dismiss-learn')?.addEventListener('click', dismissLearn);

  // 首页常驻「发前任务导航」
  const navInput = document.getElementById('nav-task-input');
  const navClearBtn = document.getElementById('nav-clear-btn');
  navInput?.addEventListener('input', () => {
    const hasVal = Boolean(navInput.value.trim());
    navClearBtn?.classList.toggle('hidden', !hasVal);
    if (!hasVal) {
      setTaskNavigatorResult(null);
      const statusEl = document.getElementById('nav-status');
      if (statusEl) statusEl.textContent = '';
    }
  });
  navInput?.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      analyzeTaskNavigation();
    }
  });
  document.getElementById('nav-analyze-btn')?.addEventListener('click', analyzeTaskNavigation);
  navClearBtn?.addEventListener('click', () => {
    if (navInput) navInput.value = '';
    navClearBtn.classList.add('hidden');
    setTaskNavigatorResult(null);
    const statusEl = document.getElementById('nav-status');
    if (statusEl) statusEl.textContent = '';
  });
  document.getElementById('nav-copy-prefixed')?.addEventListener('click', async () => {
    const text = currentNavAdvice?.prefixedPrompt || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(currentNavAdvice?.command ? `已复制带 ${currentNavAdvice.command} 前缀的任务` : '已复制任务文本');
    } catch {
      showToast('剪贴板受限，请手动复制输入框内容', true);
    }
  });
  document.getElementById('nav-copy-cmd')?.addEventListener('click', async () => {
    const cmd = currentNavAdvice?.command || '';
    if (!cmd) return;
    try {
      await navigator.clipboard.writeText(cmd);
      showToast(`已复制 ${cmd}`);
    } catch {
      showToast(`请手动输入 ${cmd}`);
    }
  });

  document.getElementById('btn-copy-handoff')?.addEventListener('click', async () => {
    const text = document.getElementById('handoff-preview-text')?.textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast('已复制结构化交接卡');
    } catch {
      showToast('剪贴板受限，请直接选中预览框内容复制', true);
    }
  });
  document.getElementById('btn-close-handoff')?.addEventListener('click', () => {
    document.getElementById('handoff-preview-box')?.classList.add('hidden');
  });

  document.getElementById('btn-refresh-audit')?.addEventListener('click', () => {
    callServer('pilot_get_dashboard').then((ok) => {
      if (ok) showToast('已刷新本地审计与会话数据');
    });
  });
  document.getElementById('btn-clear-audit')?.addEventListener('click', () => {
    confirmAction('清空审计日志？', '已清空的记录无法恢复。会话与项目文件会保留。', '清空',
      () => callServer('pilot_reset_session', { action: 'clear_audit' }));
  });

  const privacyTopBtn = document.getElementById('btn-run-privacy');
  privacyTopBtn?.addEventListener('click', () => runPrivacyCheck(privacyTopBtn));
  const privacyCertBtn = document.getElementById('btn-run-privacy-cert');
  privacyCertBtn?.addEventListener('click', () => runPrivacyCheck(privacyCertBtn));

  const weeklyBtn = document.getElementById('btn-run-weekly-audit');
  weeklyBtn?.addEventListener('click', () => runWeeklyAudit(weeklyBtn));
  document.getElementById('btn-copy-weekly-audit')?.addEventListener('click', async () => {
    if (!currentWeeklyAuditMarkdown) return;
    try {
      await navigator.clipboard.writeText(currentWeeklyAuditMarkdown);
      showToast('已复制离线体检周报，可直接粘贴进对话做 /learn 复盘');
    } catch {
      showToast('剪贴板受限，请展开下方周报手动复制', true);
    }
  });

  // 审计日志类型筛选
  document.getElementById('audit-filter-bar')?.addEventListener('click', (e) => {
    const pill = e.target.closest('button[data-filter]');
    if (!pill) return;
    currentAuditFilter = pill.dataset.filter || 'all';
    document.querySelectorAll('#audit-filter-bar .filter-pill').forEach((p) => {
      p.classList.toggle('active', p === pill);
    });
    if (currentDashboard) renderAuditLogs(currentDashboard.auditLogs || [], currentAuditFilter);
  });

  // Hook 口头指令：强制复制剪贴板，防连点叠加文案
  for (const chip of document.querySelectorAll('.phrase-chip')) {
    chip.addEventListener('click', async () => {
      const phrase = chip.dataset.copy || '';
      if (!phrase) return;
      try {
        await navigator.clipboard.writeText(phrase);
        const oldTimer = chipCopyTimers.get(chip);
        if (oldTimer) clearTimeout(oldTimer);
        chip.classList.add('copied');
        chip.textContent = `已复制 · ${phrase}`;
        showToast(`已复制「${phrase}」，直接粘贴发送即可触发 Hook`);
        const timer = setTimeout(() => {
          chip.classList.remove('copied');
          chip.textContent = phrase;
          chipCopyTimers.delete(chip);
        }, 1400);
        chipCopyTimers.set(chip, timer);
      } catch {
        showToast(`请手动在对话中发送：${phrase}`);
      }
    });
  }
}

function applyHostTheme(ctx) {
  if (ctx?.theme) {
    applyDocumentTheme(ctx.theme);
    document.documentElement.dataset.theme = ctx.theme;
  }
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
}

// 必须在 app.connect() 之前注册回调，避免错过宿主首包消息
app.ontoolinput = () => {};
app.ontoolresult = (result) => {
  if (result?.structuredContent) {
    receivedInitialResult = true;
    renderDashboard(result.structuredContent);
  }
};
app.onhostcontextchanged = (ctx) => applyHostTheme(ctx);

async function init() {
  bindEvents();
  await app.connect();
  applyHostTheme(app.getHostContext());

  // 给宿主预留充裕窗口投递 open_control_panel 的 ontoolresult，避免与兜底拉取竞态重复扫描
  await new Promise((resolve) => setTimeout(resolve, 350));
  if (!receivedInitialResult) {
    await callServer('pilot_get_dashboard');
  }
}

init().catch((err) => {
  showToast(`初始化失败: ${err?.message || err}`, true);
});
