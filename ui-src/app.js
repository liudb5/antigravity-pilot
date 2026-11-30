import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'AGY Pilot', version: '1.0.0' }, {});

let currentDashboard = null;
let toastTimer = null;
let receivedInitialResult = false;

function showToast(text) {
  const el = document.getElementById('toast-bar');
  if (!el) return;
  el.textContent = text;
  el.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

function renderTagList(containerId, items, configKey) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.innerHTML = '';
  if (!items || items.length === 0) {
    const empty = document.createElement('span');
    empty.className = 'hint';
    empty.textContent = '暂无自定义条目';
    container.appendChild(empty);
    return;
  }

  for (const item of items) {
    const tag = document.createElement('span');
    tag.className = 'tag-item';
    const text = document.createElement('span');
    text.textContent = item;
    const btn = document.createElement('button');
    btn.className = 'tag-remove';
    btn.type = 'button';
    btn.textContent = '×';
    btn.title = '移除';
    btn.addEventListener('click', () => {
      const next = items.filter((entry) => entry !== item);
      updateConfig({ [configKey]: next });
    });
    tag.append(text, btn);
    container.appendChild(tag);
  }
}

function renderSessions(sessions) {
  const container = document.getElementById('sessions-list');
  if (!container) return;
  container.innerHTML = '';
  if (!sessions || sessions.length === 0) {
    container.textContent = '暂无活跃本地会话记录';
    return;
  }

  for (const sess of sessions) {
    const card = document.createElement('div');
    card.className = 'session-item';

    const head = document.createElement('div');
    head.className = 'session-head';
    const title = document.createElement('strong');
    title.textContent = String(sess.conversationId || 'default').slice(0, 18);

    const flags = [];
    if (sess.circuitBreakerTripped) flags.push('熔断锁定');
    if (sess.planLockActive && !sess.planApproved) flags.push('待审批');
    if (flags.length === 0) flags.push('正常');

    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = flags.join(' / ');
    head.append(title, badge);

    const meta = document.createElement('div');
    meta.className = 'hint';
    meta.textContent = `改源码 ${sess.editedCount || 0} 个 · 重试 ${sess.retryCount || 0} 次`;

    card.append(head, meta);
    container.appendChild(card);
  }
}

function renderAuditLogs(logs) {
  const container = document.getElementById('audit-list');
  if (!container) return;
  container.innerHTML = '';
  if (!logs || logs.length === 0) {
    container.textContent = '暂无拦截或重试记录';
    return;
  }

  for (const log of logs) {
    const item = document.createElement('div');
    item.className = 'audit-item';

    const head = document.createElement('div');
    head.className = 'audit-head';
    const left = document.createElement('strong');
    left.textContent = `${log.event || ''} · ${log.action || ''}`;
    const right = document.createElement('span');
    right.className = 'hint';
    right.textContent = log.ts || '';
    head.append(left, right);

    const body = document.createElement('div');
    body.textContent = log.reason || '';

    item.append(head, body);
    container.appendChild(item);
  }
}

function renderPrivacy(privacy) {
  const dot = document.getElementById('privacy-dot');
  const statusEl = document.getElementById('privacy-status-text');
  const detailEl = document.getElementById('privacy-detail');
  if (!privacy) return;

  if (privacy.passed) {
    dot?.classList.remove('warn');
    if (statusEl) {
      statusEl.textContent = `100% 离线零外联 · 已审 ${privacy.pythonFilesScanned} 个 Python 模块`;
    }
  } else {
    dot?.classList.add('warn');
    if (statusEl) {
      statusEl.textContent = '发现异常项，请检查审计详情';
    }
  }

  if (detailEl) {
    detailEl.textContent = JSON.stringify(privacy, null, 2);
  }
}

function renderDashboard(data) {
  if (!data || !data.config) return;
  currentDashboard = data;
  const cfg = data.config;

  document.getElementById('cfg-routingMode').value = cfg.routingMode || 'auto';
  document.getElementById('cfg-accountTier').value = cfg.accountTier || 'free';
  document.getElementById('cfg-routingBadgeMode').value = cfg.routingBadgeMode || 'all';
  document.getElementById('cfg-hookNoticeMode').value = cfg.hookNoticeMode || 'all';
  const predEl = document.getElementById('cfg-nextPromptPredictions');
  if (predEl) predEl.checked = Boolean(cfg.nextPromptPredictions);
  const quotaEl = document.getElementById('cfg-quotaSaverMode');
  if (quotaEl) quotaEl.checked = Boolean(cfg.quotaSaverMode);
  document.getElementById('cfg-maxRetries').value = String(cfg.maxRetries ?? 3);
  document.getElementById('cfg-circuitBreakerThreshold').value = String(
    cfg.circuitBreakerThreshold ?? 3
  );
  document.getElementById('cfg-planApprovalGuard').checked = Boolean(cfg.planApprovalGuard);
  document.getElementById('cfg-deliveryTestGate').checked = Boolean(cfg.deliveryTestGate);
  document.getElementById('cfg-deliveryTestCmd').value = cfg.deliveryTestCmd || '';
  document.getElementById('cfg-privacyGuardMode').value = cfg.privacyGuardMode || 'deny';
  document.getElementById('cfg-outboundNetworkGuard').value =
    cfg.outboundNetworkGuard || 'force_ask';
  document.getElementById('cfg-dangerousCommandGuard').value =
    cfg.dangerousCommandGuard || 'force_ask';

  renderTagList('allowlist-tags', cfg.sensitivePathAllowlist || [], 'sensitivePathAllowlist');
  renderTagList('denylist-tags', cfg.sensitivePathPatterns || [], 'sensitivePathPatterns');

  const stats = data.stats || {};
  document.getElementById('stat-blocked').textContent = String(stats.blockedCount ?? 0);
  document.getElementById('stat-retry').textContent = String(stats.retryCount ?? 0);
  document.getElementById('stat-breaker').textContent = String(stats.breakerCount ?? 0);
  document.getElementById('stat-locked').textContent = String(stats.lockedSessions ?? 0);

  renderSessions(data.sessions || []);
  renderAuditLogs(data.auditLogs || []);
  renderPrivacy(data.privacy);

  if (data.actionResult) {
    showToast(data.actionResult);
  }
}

async function callServer(name, args = {}) {
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (res?.isError) {
      const errText = res.content?.[0]?.text || '参数或执行被拒绝';
      showToast(`操作失败: ${errText}`);
      return false;
    }
    if (res?.structuredContent) {
      if (name === 'pilot_check_privacy') {
        renderPrivacy(res.structuredContent);
        showToast(
          res.structuredContent.passed
            ? '离线零外联自检通过（0 外部网络库 / 0 外部 URL）'
            : '离线自检发现异常项'
        );
      } else {
        renderDashboard(res.structuredContent);
      }
    }
    return true;
  } catch (err) {
    showToast(`操作失败: ${err?.message || err}`);
    return false;
  }
}

async function updateConfig(patch) {
  const ok = await callServer('pilot_update_config', { patch });
  if (ok) {
    showToast('配置已保存到本地');
  }
}

function bindEvents() {
  // Tab 切换
  for (const btn of document.querySelectorAll('.tab-btn')) {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach((c) => c.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`tab-${target}`)?.classList.add('active');
    });
  }

  // 下拉与开关即时持久化
  const selectMap = {
    'cfg-routingMode': 'routingMode',
    'cfg-accountTier': 'accountTier',
    'cfg-routingBadgeMode': 'routingBadgeMode',
    'cfg-hookNoticeMode': 'hookNoticeMode',
    'cfg-privacyGuardMode': 'privacyGuardMode',
    'cfg-outboundNetworkGuard': 'outboundNetworkGuard',
    'cfg-dangerousCommandGuard': 'dangerousCommandGuard',
  };
  for (const [elId, key] of Object.entries(selectMap)) {
    document.getElementById(elId)?.addEventListener('change', (e) => {
      updateConfig({ [key]: e.target.value });
    });
  }

  document.getElementById('cfg-maxRetries')?.addEventListener('change', (e) => {
    updateConfig({ maxRetries: Number(e.target.value) });
  });
  document.getElementById('cfg-circuitBreakerThreshold')?.addEventListener('change', (e) => {
    updateConfig({ circuitBreakerThreshold: Number(e.target.value) });
  });
  document.getElementById('cfg-planApprovalGuard')?.addEventListener('change', (e) => {
    updateConfig({ planApprovalGuard: Boolean(e.target.checked) });
  });
  document.getElementById('cfg-deliveryTestGate')?.addEventListener('change', (e) => {
    updateConfig({ deliveryTestGate: Boolean(e.target.checked) });
  });
  document.getElementById('cfg-nextPromptPredictions')?.addEventListener('change', async (e) => {
    const enabled = Boolean(e.target.checked);
    const ok = await callServer('pilot_update_config', {
      patch: { nextPromptPredictions: enabled },
    });
    if (!ok) {
      // 保存失败时还原界面开关状态，保持与本地落盘一致
      e.target.checked = !enabled;
      return;
    }
    // 若当前视图绑定了对话上下文，同步透传开关变更确保当前会话即时生效
    const caps = app.getHostCapabilities?.();
    if (caps?.updateModelContext) {
      try {
        await app.updateModelContext({
          content: [
            {
              type: 'text',
              text: enabled
                ? '[AGY Pilot 下一条消息预测] 用户已在控制面板开启此功能：请在每次正式回复末尾附加 2–3 条编号（1/2/3）的下一条消息建议。'
                : '[AGY Pilot 下一条消息预测] 用户已在控制面板关闭此功能：请停止在回复末尾附加下一条消息建议。',
            },
          ],
        });
      } catch {
        // 忽略不支持的视图（如 global 视图）
      }
    }
    showToast(enabled ? '已开启下一条消息预测' : '已关闭下一条消息预测');
  });
  document.getElementById('cfg-quotaSaverMode')?.addEventListener('change', async (e) => {
    const enabled = Boolean(e.target.checked);
    const ok = await callServer('pilot_update_config', {
      patch: { quotaSaverMode: enabled },
    });
    if (!ok) {
      e.target.checked = !enabled;
      return;
    }
    const caps = app.getHostCapabilities?.();
    if (caps?.updateModelContext) {
      try {
        await app.updateModelContext({
          content: [
            {
              type: 'text',
              text: enabled
                ? '[AGY Pilot 省额保缓存] 用户已在控制面板开启省额保缓存模式：请优先在当前单主模型会话内按需读取 Skills 完成任务以吃满 Prompt Cache，避免自动派发插件子 Agent。'
                : '[AGY Pilot 省额保缓存] 用户已在控制面板关闭省额保缓存模式：恢复按任务规模自动路由与按需派发专家子 Agent（仍优先保护长上下文 Prompt Cache）。',
            },
          ],
        });
      } catch {
        // 忽略不支持的视图
      }
    }
    showToast(enabled ? '已开启省额保缓存模式' : '已关闭省额保缓存模式');
  });

  document.getElementById('btn-save-test-cmd')?.addEventListener('click', () => {
    const val = document.getElementById('cfg-deliveryTestCmd')?.value || '';
    updateConfig({ deliveryTestCmd: val.trim() });
  });

  const addAllowPattern = () => {
    const input = document.getElementById('input-allow-pattern');
    const val = (input?.value || '').trim();
    if (!val || !currentDashboard) return;
    const prev = currentDashboard.config.sensitivePathAllowlist || [];
    if (!prev.includes(val)) {
      updateConfig({ sensitivePathAllowlist: [...prev, val] });
    }
    input.value = '';
  };

  document.getElementById('btn-add-allow')?.addEventListener('click', addAllowPattern);
  document.getElementById('input-allow-pattern')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addAllowPattern();
    }
  });

  const addDenyPattern = () => {
    const input = document.getElementById('input-deny-pattern');
    const val = (input?.value || '').trim();
    if (!val || !currentDashboard) return;
    const prev = currentDashboard.config.sensitivePathPatterns || [];
    if (!prev.includes(val)) {
      updateConfig({ sensitivePathPatterns: [...prev, val] });
    }
    input.value = '';
  };

  document.getElementById('btn-add-deny')?.addEventListener('click', addDenyPattern);
  document.getElementById('input-deny-pattern')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addDenyPattern();
    }
  });

  document.getElementById('btn-reset-deny')?.addEventListener('click', () => {
    callServer('pilot_reset_session', { action: 'reset_sensitive_patterns' });
  });

  document.getElementById('btn-unlock-all')?.addEventListener('click', () => {
    callServer('pilot_reset_session', { action: 'unlock_sessions' });
  });
  document.getElementById('btn-refresh-audit')?.addEventListener('click', () => {
    callServer('pilot_get_dashboard');
  });
  document.getElementById('btn-clear-audit')?.addEventListener('click', () => {
    callServer('pilot_reset_session', { action: 'clear_audit' });
  });
  document.getElementById('btn-run-privacy')?.addEventListener('click', () => {
    callServer('pilot_check_privacy');
  });

  // 快捷指令：优先直接附加到对话上下文，不支持时回退剪贴板复制
  for (const chip of document.querySelectorAll('.phrase-chip')) {
    chip.addEventListener('click', async () => {
      const phrase = chip.dataset.copy || '';
      if (!phrase) return;
      const caps = app.getHostCapabilities?.();
      if (caps?.updateModelContext) {
        try {
          await app.updateModelContext({ content: [{ type: 'text', text: phrase }] });
          showToast(`已附加到下条消息上下文: ${phrase}`);
          return;
        } catch {
          // 回退到剪贴板复制
        }
      }
      try {
        await navigator.clipboard.writeText(phrase);
        showToast(`已复制: ${phrase}`);
      } catch {
        showToast(`请手动使用指令: ${phrase}`);
      }
    });
  }
}

function applyHostTheme(ctx) {
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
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

  // 仅当宿主未通过 ontoolresult 推送初始数据时才主动拉取，避免重复运行全量扫描
  await new Promise((resolve) => setTimeout(resolve, 120));
  if (!receivedInitialResult) {
    await callServer('pilot_get_dashboard');
  }
}

init().catch((err) => {
  showToast(`初始化失败: ${err?.message || err}`);
});
