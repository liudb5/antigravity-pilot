import {
  bindDelivery,
  renderDelivery,
  selectReview,
  confirmAction,
  shortSessionId,
  sessionDisplayTitle,
  sessionCompactLabel,
  sessionTooltip,
} from './delivery.js';
import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

// 版本号由 build.mjs 从 plugin.json 注入（esbuild define），避免多处硬编码漂移
/* global __AGY_PILOT_VERSION__ */
const app = new App({ name: 'AGY Pilot', version: __AGY_PILOT_VERSION__ }, {});

const ROUTING_MODE_DESC = {
  auto: '结合任务风险、用户指令和模块依赖在 L0–L4 之间选择。',
  plan_first: '修改源码前默认进入 Plan 审批锁，经你明确同意后再动手改代码。',
  guard_only: '保留原生对话节奏，仅运行隐私、外传、高危命令与熔断等确定性护栏。',
};

const MODEL_ROUTING_MODE_META = {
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

const BREAKER_MODE_DESC = {
  force_ask: '连续失败达阈值后，下次写操作强制弹窗确认，点击允许即当场解锁继续当前回合。',
  deny: '连续失败达阈值后严格锁定写操作，需回复「解除熔断」或在控制面板解锁。',
  off: '关闭连续失败熔断保护，不再对写操作施加失败计数门禁。',
};

const ACTION_META = {
  deny: { label: '硬拦截', cls: 'pill-danger', group: 'block' },
  force_ask: { label: '强制确认', cls: 'pill-warn', group: 'block' },
  ask: { label: '边界确认', cls: 'pill-warn', group: 'block' },
  redact_output: { label: '输出脱敏', cls: 'pill-warn', group: 'block' },
  continue: { label: '自动重试', cls: 'pill-ok', group: 'retry' },
  circuit_breaker: { label: '熔断触发', cls: 'pill-danger', group: 'breaker' },
  breaker_unlocked: { label: '弹窗解锁', cls: 'pill-ok', group: 'breaker' },
};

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

function formatRelativeTime(tsSeconds) {
  if (!tsSeconds || Number.isNaN(Number(tsSeconds))) return '刚刚';
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000 - Number(tsSeconds)));
  if (diffSec < 60) return '刚刚';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

function formatAuditTime(isoStr) {
  if (!isoStr) return '';
  const dt = new Date(isoStr);
  if (Number.isNaN(dt.getTime())) return String(isoStr).slice(11, 19);
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  return `${(num / 1024).toFixed(1)} KB`;
}

function syncSegmentValue(containerId, value) {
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

// A preview belongs to one host-confirmed thread, turn and draft. Only an explicit
// click can arm it. Polling never reads a draft from the native composer.
function createSessionGuide() {
  const el = name => document.getElementById('guide-' + name);
  const titles = { stay: '留在当前会话', compact: '建议压缩上下文', handoff: '建议带摘要续接', new: '建议新开会话' };
  const modes = { remind: '仅提醒', assist: '智能辅助', auto: '自动续接' };
  const policy = {
    remind: '只给出建议和可复制的消息，不会发送。',
    assist: '预览后由你点击发送，在同一项目启动后台会话。',
    auto: '可为一条独立任务授权等待，当前回合正常完成后自动新建并发送。离开总览、关闭面板或等待 15 分钟后取消。',
  };
  let source, preview, timer, deadline = 0, version = 0, sending = false;
  const status = text => { el('status').textContent = text; };
  const visible = () => !document.hidden && document.getElementById('tab-home').classList.contains('active');
  // Antigravity 2.43.1+ (2.x) documents target:new and its ID receipt.
  // Generic ui/message support alone could post to the current thread.
  const isSupportedDesktopVersion = ver => {
    const match = typeof ver === 'string' && /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(ver);
    if (!match) return false;
    const [major, minor, patch] = match.slice(1).map(Number);
    return major === 2 && (minor > 43 || (minor === 43 && patch >= 1));
  };
  const desktopBridge = () => app.getHostVersion()?.version === '1.0.0' && Boolean(source?.panelBinding);
  const supported = (proof = preview) => {
    const host = app.getHostVersion();
    return Boolean(app.getHostCapabilities()?.message && /^(?:google )?antigravity(?: app)?$/i.test(host?.name)
      && (isSupportedDesktopVersion(host.version)
        || (desktopBridge() && isSupportedDesktopVersion(proof?.desktopVersion))));
  };
  const reset = (note = '') => {
    ++version;
    clearTimeout(timer);
    preview = null;
    deadline = 0;
    el('cancel').classList.add('hidden');
    el('result').classList.add('hidden');
    el('message').textContent = '';
    el('check').disabled = false;
    status(note);
  };
  function collapse() {
    reset();
    el('form').classList.add('hidden');
    el('open').setAttribute('aria-expanded', 'false');
    el('open').textContent = '判断下一步';
  }
  function leave() {
    if (deadline || sending) reset('已停止等待。若正在提交，请先核对项目侧栏。');
  }
  function render(data) {
    const active = data.sessions?.find(s => s.conversationId === data.activeConversationId);
    const advice = active?.sessionAdvice;
    const mode = data.config.sessionMode;
    const id = active?.conversationId;
    const turnKey = advice?.turnKey;
    const panelBinding = data.panelBinding;
    if (source?.conversationId !== id || source?.turnKey !== turnKey || source?.panelBinding !== panelBinding) {
      collapse();
      el('task').value = '';
    } else if (source?.mode !== mode) reset();
    source = { conversationId: id, turnKey, mode, panelBinding };
    document.getElementById('session-guide').classList.toggle('hidden', !advice);
    if (!advice) return;
    el('title').textContent = titles[advice.action];
    el('reason').textContent = advice.reason;
    el('meta').textContent = modes[mode] + ' · 已观察 ' + advice.turns + ' 轮';
    el('policy').textContent = policy[mode];
    el('open').disabled = !turnKey;
  }
  async function request(operation, extra = {}) {
    const result = await app.callServerTool({ name: 'pilot_session_transition',
      arguments: { ...source, operation, ...extra, ...(desktopBridge() ? {desktopBridge: true} : {}) } });
    if (result?.isError || !result?.structuredContent || result.structuredContent.turnKey !== source.turnKey) {
      throw new Error(result?.content?.[0]?.text || '无法核对回合，请刷新后重试。');
    }
    return result.structuredContent;
  }
  function showPreview() {
    const blank = el('blank').checked;
    const { draft, summary, block, canWait, project, advisor, advice } = preview;
    el('message').textContent = blank ? draft : draft + '\n\n' + summary;
    el('decision').textContent = titles[advice.action] + ' · ' + advice.reason;
    el('model').textContent = '本地导航建议  ' + [advisor.model, advisor.effort, advisor.mode].join(' · ')
      + '（' + advisor.source + '）。' + (advisor.warning || '');
    const wait = blank && canWait;
    const enabled = source.mode !== 'remind' && supported() && (!block || wait);
    el('launch').classList.toggle('hidden', !enabled);
    el('launch').textContent = wait ? '授权空闲后自动发送一次' : '新建并发送';
    el('result').classList.remove('hidden');
    if (source.mode === 'remind') return status('仅提醒模式，消息可手动复制。');
    if (!supported()) {
      const host = app.getHostVersion();
      const label = [host?.name, host?.version].filter(Boolean).join(' ').slice(0, 80);
      return status('未确认宿主支持定向新建会话（' + (label || '未知宿主') + '），请复制后手动新建。');
    }
    if (!enabled) return status(block + (canWait ? '仅独立任务可预约。' : '可复制后手动处理。'));
    status('目标项目 ' + project + '。将向宿主请求新会话，请先确认版本支持并核对消息。');
  }
  async function analyze() {
    const draft = el('task').value.trim();
    reset();
    if (!draft) return status('请先写下下一步任务。');
    const seq = version;
    el('check').disabled = true;
    try {
      const result = await request('preview', { draft });
      if (seq !== version) return;
      preview = { ...result, draft };
      el('blank').checked = result.advice.action === 'new';
      showPreview();
    } catch (error) {
      if (seq === version) status(error.message);
    } finally {
      if (seq === version) el('check').disabled = false;
    }
  }
  async function launch(seq) {
    if (seq !== version || !preview || !visible() || !supported() || sending) return;
    const valid = () => seq === version && visible() && (!deadline || Date.now() < deadline);
    try {
      let evidence = preview;
      if (deadline) {
        if (!valid()) return reset('等待已到期，未发送。');
        evidence = await request('status');
        if (seq !== version) return;
        if (!valid()) return reset('等待已结束，未发送。');
        if (evidence.canWait) {
          timer = setTimeout(() => launch(seq), 4000);
          return;
        }
      }
      if (evidence.block) return reset(evidence.block + ' 未发送。');
      const text = el('message').textContent;
      sending = true;
      el('cancel').classList.add('hidden');
      status('正在核对当前回合并登记一次性请求…');
      const result = await request('claim', { updatedAt: evidence.updatedAt });
      if (!valid() || !result.reserved || !supported(result)) {
        if (seq === version) reset('会话状态已变化，未发送。');
        return;
      }
      deadline = 0;
      status('正在请求新会话，请勿重复提交…');
      const origin = source.conversationId;
      let note = '发送结果不明，请核对项目侧栏。不会自动重试。';
      try {
        const reply = await app.sendMessage({ role: 'user', content: [{ type: 'text', text }],
          _meta: { 'com.google.antigravity/message': { target: 'new' } } }, { timeout: 15000 });
        const cid = reply?._meta?.['com.google.antigravity/message']?.conversationId;
        if (reply?.isError) note = '宿主拒绝了请求，请核对项目侧栏。不会自动重试。';
        else if (typeof cid === 'string' && /^[\w-]{1,80}$/.test(cid) && cid !== origin) {
          note = '宿主返回新会话 ID ' + cid + '，请在项目侧栏核对。';
        }
      } catch { /* no fallback to the current thread, even on timeout */ }
      if (seq === version) {
        el('task').value = '';
        reset(note);
      } else showToast(note);
    } catch (error) {
      if (seq === version) reset(error.message + ' 未发送。');
    } finally {
      sending = false;
    }
  }
  el('open').onclick = () => {
    if (!el('form').classList.contains('hidden')) return collapse();
    el('form').classList.remove('hidden');
    el('open').setAttribute('aria-expanded', 'true');
    el('open').textContent = '留在当前会话';
    el('task').focus();
  };
  el('check').onclick = analyze;
  el('task').oninput = () => reset();
  el('blank').onchange = () => {
    if (deadline || sending) reset('选择已变化，请重新预览。');
    else if (preview) showPreview();
  };
  el('launch').onclick = () => {
    if (!preview || !visible() || !supported() || sending || deadline || source.mode === 'remind') return;
    if (preview.canWait && el('blank').checked && source.mode === 'auto') {
      deadline = Date.now() + 900000;
      status('正在等待本轮正常结束。保持总览打开，最多等待 15 分钟。');
      el('cancel').classList.remove('hidden');
    }
    el('launch').classList.add('hidden');
    el('check').disabled = true;
    launch(version);
  };
  el('cancel').onclick = () => reset('已取消等待，未发送。');
  document.getElementById('cfg-sessionMode').addEventListener('click', () => reset());
  document.addEventListener('visibilitychange', () => { if (document.hidden) leave(); });
  window.addEventListener('pagehide', leave);
  for (const name of ['copy', 'compact']) {
    el(name).onclick = async () => {
      const text = name === 'compact' ? '/compact' : el('message').textContent;
      try {
        await navigator.clipboard.writeText(text);
        showToast(name === 'compact' ? '已复制 /compact，请在当前会话粘贴执行' : '已复制新会话消息');
      } catch { showToast(name === 'compact' ? '请手动输入 /compact' : '请直接选中预览内容复制', true); }
    };
  }
  return { render, leave };
}

const sessionGuide = createSessionGuide();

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

function renderTagList(containerId, items, configKey) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.replaceChildren();
  if (!items || items.length === 0) {
    const empty = document.createElement('span');
    empty.className = 'control-desc';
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
    btn.title = '移除规则';
    btn.addEventListener('click', () => {
      updateListRule(configKey, 'remove', item);
    });
    tag.append(text, btn);
    container.appendChild(tag);
  }
}

const UNGROUPED_PROJECT = '__ungrouped__';

function renderProjectFilters(sessions) {
  const bar = document.getElementById('session-project-filters');
  if (!bar) return;
  bar.replaceChildren();
  const counts = new Map();
  let ungroupedCount = 0;
  for (const sess of sessions || []) {
    const proj = String(sess.projectName || '').trim();
    if (proj) {
      counts.set(proj, (counts.get(proj) || 0) + 1);
    } else {
      ungroupedCount += 1;
    }
  }
  const groupCount = counts.size + (ungroupedCount > 0 ? 1 : 0);
  if (counts.size === 0 || groupCount < 2) {
    currentProjectFilter = 'all';
    bar.classList.add('hidden');
    return;
  }
  if (
    currentProjectFilter !== 'all' &&
    currentProjectFilter !== UNGROUPED_PROJECT &&
    !counts.has(currentProjectFilter)
  ) {
    currentProjectFilter = 'all';
  }
  if (currentProjectFilter === UNGROUPED_PROJECT && ungroupedCount === 0) {
    currentProjectFilter = 'all';
  }
  bar.classList.remove('hidden');

  const items = [
    { key: 'all', label: `全部 (${sessions.length})` },
    ...[...counts.entries()].map(([name, cnt]) => ({ key: name, label: `${name} (${cnt})` })),
  ];
  if (ungroupedCount > 0) {
    items.push({ key: UNGROUPED_PROJECT, label: `未归类 (${ungroupedCount})` });
  }

  for (const item of items) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `filter-pill${currentProjectFilter === item.key ? ' active' : ''}`;
    btn.dataset.projectFilter = item.key;
    btn.textContent = item.label;
    btn.addEventListener('click', () => {
      currentProjectFilter = item.key;
      renderSessions(currentDashboard?.sessions || [], currentDashboard?.activeConversationId || null);
    });
    bar.appendChild(btn);
  }
}

function renderSessions(sessions, activeConvId = null) {
  const container = document.getElementById('sessions-list');
  if (!container) return;
  renderProjectFilters(sessions || []);
  container.replaceChildren();
  if (!sessions || sessions.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = '暂无活跃本地会话记录';
    container.appendChild(empty);
    return;
  }

  const filtered = sessions.filter((sess) => {
    if (currentProjectFilter === 'all') return true;
    const proj = String(sess.projectName || '').trim();
    if (currentProjectFilter === UNGROUPED_PROJECT) return !proj;
    return proj === currentProjectFilter;
  });

  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = '当前项目筛选下暂无会话记录';
    container.appendChild(empty);
    return;
  }

  for (const sess of filtered) {
    const rawId = String(sess.conversationId || 'default');
    const shortId = shortSessionId(rawId);
    const proj = String(sess.projectName || '').trim();
    const display = sessionDisplayTitle(sess);
    const tooltip = sessionTooltip(sess);
    const isCurrent = Boolean(activeConvId && rawId === activeConvId);
    const locked = Boolean(
      sess.circuitBreakerTripped || (sess.planLockActive && !sess.planApproved)
    );
    const card = document.createElement('div');
    card.className = `session-item${locked ? ' is-locked' : ''}${isCurrent ? ' is-current' : ''}`;

    const head = document.createElement('div');
    head.className = 'session-head';

    const idWrap = document.createElement('div');
    idWrap.className = 'session-id-wrap';

    const dot = document.createElement('span');
    dot.className = 'test-dot';
    if (sess.lastTestPassed === true) {
      dot.classList.add('pass');
      dot.title = '最近测试通过';
    } else if (sess.lastTestPassed === false) {
      dot.classList.add('fail');
      dot.title = '最近测试失败';
    } else {
      dot.title = '尚未运行测试';
    }
    idWrap.appendChild(dot);

    if (proj) {
      const projBadge = document.createElement('span');
      projBadge.className = 'session-project-badge';
      projBadge.textContent = proj;
      projBadge.title = `所属项目：${proj}`;
      idWrap.appendChild(projBadge);
    }

    if (isCurrent) {
      const currentBadge = document.createElement('span');
      currentBadge.className = 'pill-badge pill-current';
      currentBadge.textContent = '当前对话';
      idWrap.appendChild(currentBadge);
    }

    const badge = document.createElement('span');
    badge.className = 'pill-badge';
    if (sess.circuitBreakerTripped) {
      badge.classList.add('pill-danger');
      badge.textContent = '熔断锁定';
    } else if (sess.planLockActive && !sess.planApproved) {
      badge.classList.add('pill-warn');
      badge.textContent = '待审批';
    } else {
      badge.classList.add('pill-ok');
      badge.textContent = '正常';
    }
    idWrap.appendChild(badge);

    const timeEl = document.createElement('span');
    timeEl.className = 'session-time';
    timeEl.textContent = formatRelativeTime(sess.updatedAt);

    head.append(idWrap, timeEl);

    const titleEl = document.createElement('div');
    titleEl.className = `session-title${display.isFallback ? ' is-fallback' : ''}`;
    titleEl.textContent = display.text;
    titleEl.title = tooltip;

    const foot = document.createElement('div');
    foot.className = 'session-foot';

    const meta = document.createElement('div');
    meta.className = 'session-meta';
    const leftMeta = document.createElement('span');
    const idCode = document.createElement('span');
    idCode.className = 'session-id';
    idCode.textContent = `#${shortId}`;
    idCode.title = rawId;
    const statsSpan = document.createElement('span');
    statsSpan.textContent = ` · 改源码 ${sess.editedCount || 0} 个 · 重试 ${sess.retryCount || 0} 次`;
    leftMeta.append(idCode, statsSpan);
    meta.appendChild(leftMeta);

    const actions = document.createElement('div');
    actions.className = 'session-actions';

    const handoffBtn = document.createElement('button');
    handoffBtn.type = 'button';
    handoffBtn.className = 'btn btn-xs btn-ghost';
    handoffBtn.textContent = '交接卡';
    handoffBtn.title = '导出该会话的结构化 Markdown 交接卡骨架';
    handoffBtn.addEventListener('click', () => exportSessionHandoff(rawId));
    actions.appendChild(handoffBtn);

    if (locked) {
      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button';
      unlockBtn.className = 'btn btn-xs btn-warning';
      unlockBtn.textContent = '解锁';
      unlockBtn.addEventListener('click', () => {
        callServer('pilot_reset_session', {
          action: 'unlock_sessions',
          conversationId: rawId,
        });
      });
      actions.appendChild(unlockBtn);
    }

    const review = document.createElement('button');
    review.type = 'button';
    review.className = 'btn btn-xs btn-secondary';
    review.textContent = '验收';
    review.addEventListener('click', () => { selectReview(rawId); switchTab('verify'); });

    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'btn btn-xs btn-danger-ghost';
    remove.textContent = '清理';
    const confirmLabel = sessionCompactLabel(sess);
    remove.addEventListener('click', () => confirmAction(
      '清理此会话？',
      `移除 ${confirmLabel} 的 Pilot 状态、锁与审计记录。保留宿主对话和项目文件。`,
      '确认清理',
      async () => {
        if (await callServer('pilot_reset_session', {action: 'clear_session', conversationId: rawId})) {
          document.getElementById('handoff-preview-box').classList.add('hidden');
          document.getElementById('handoff-preview-text').textContent = '';
        }
      }
    ));
    actions.append(review, remove);
    foot.append(meta, actions);

    card.append(head, titleEl, foot);
    container.appendChild(card);
  }
}

function renderAuditLogs(logs) {
  const container = document.getElementById('audit-list');
  if (!container) return;
  container.replaceChildren();

  const filtered = (logs || []).filter((log) => {
    if (currentAuditFilter === 'all') return true;
    const meta = ACTION_META[log.action] || { group: 'block' };
    return meta.group === currentAuditFilter;
  });

  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent =
      currentAuditFilter === 'all' ? '暂无拦截或重试记录' : '当前筛选分类下暂无记录';
    container.appendChild(empty);
    return;
  }

  for (const log of filtered) {
    const meta = ACTION_META[log.action] || {
      label: log.action || '事件',
      cls: '',
    };

    const item = document.createElement('div');
    item.className = 'audit-item';

    const head = document.createElement('div');
    head.className = 'audit-head';

    const tags = document.createElement('div');
    tags.className = 'audit-tags';

    const actionPill = document.createElement('span');
    actionPill.className = `pill-badge ${meta.cls}`;
    actionPill.textContent = meta.label;
    tags.appendChild(actionPill);

    if (log.event) {
      const eventPill = document.createElement('span');
      eventPill.className = 'pill-badge';
      eventPill.textContent = log.event;
      tags.appendChild(eventPill);
    }

    if (log.tool) {
      const toolCode = document.createElement('code');
      toolCode.textContent = log.tool;
      tags.appendChild(toolCode);
    }

    const timeEl = document.createElement('span');
    timeEl.className = 'audit-time';
    timeEl.textContent = formatAuditTime(log.ts);
    timeEl.title = log.ts || '';
    head.append(tags, timeEl);

    const body = document.createElement('div');
    body.className = 'audit-body';
    body.textContent = log.reason || '';

    item.append(head, body);
    container.appendChild(item);
  }
}

function renderPrivacy(privacy) {
  if (!privacy) return;
  const passed = Boolean(privacy.passed);
  const violations =
    (privacy.pythonViolations?.length || 0) + (privacy.htmlViolations?.length || 0);

  document.getElementById('privacy-dot')?.classList.toggle('warn', !passed);
  document.getElementById('privacy-ring')?.classList.toggle('warn', !passed);
  document.getElementById('cert-badge-icon')?.classList.toggle('warn', !passed);

  const statusEl = document.getElementById('privacy-status-text');
  if (statusEl) {
    statusEl.textContent = passed
      ? `100% 离线零外联 · 已审 ${privacy.pythonFilesScanned || 0} 个模块`
      : `自检发现 ${violations} 项异常，请查看审计详情`;
  }

  const certTitle = document.getElementById('cert-title');
  const certSub = document.getElementById('cert-sub');
  if (certTitle) {
    certTitle.textContent = passed ? '离线零外联审计通过' : '发现潜在外联异常项';
  }
  if (certSub) {
    certSub.textContent = passed
      ? '纯标准库 stdio 通信 · 无监听端口 · 物理 CSP 阻断外联'
      : '请展开下方原始审计 JSON 检查具体违规位置';
  }

  const pyCount = document.getElementById('cert-py-count');
  if (pyCount) pyCount.textContent = `${privacy.pythonFilesScanned ?? 0} 个`;

  const violEl = document.getElementById('cert-violations');
  if (violEl) violEl.textContent = String(violations);

  const sizeEl = document.getElementById('cert-panel-size');
  if (sizeEl) sizeEl.textContent = formatBytes(privacy.panelHtmlBytes);

  const cspEl = document.getElementById('cert-csp-text');
  if (cspEl && privacy.cspPolicy) cspEl.textContent = privacy.cspPolicy;

  const detailEl = document.getElementById('privacy-detail');
  if (detailEl) detailEl.textContent = JSON.stringify(privacy, null, 2);
}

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
  renderTagList('allowlist-tags', allowlist, 'sensitivePathAllowlist');
  renderTagList('denylist-tags', denylist, 'sensitivePathPatterns');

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

  renderSessions(data.sessions || [], data.activeConversationId || null);
  renderAuditLogs(data.auditLogs || []);
  renderPrivacy(data.privacy);

  if (showActionToast && actionResult) {
    showToast(actionResult);
  }
}

function renderModelRoutingControl(cfg, desktopStatus) {
  const rawMode = cfg?.modelRoutingMode || 'off';
  const meta = MODEL_ROUTING_MODE_META[rawMode] || MODEL_ROUTING_MODE_META.off;
  syncSegmentValue('cfg-modelRoutingMode', rawMode === 'desktop_draft' ? '' : rawMode);
  const tagEl = document.getElementById('tag-modelRoutingMode');
  if (tagEl) tagEl.textContent = meta.tag;
  const descEl = document.getElementById('desc-modelRoutingMode');
  if (descEl) descEl.textContent = meta.desc;

  const isMac = desktopStatus ? Boolean(desktopStatus.supported) : true;
  const desktopBtn = document.querySelector('#cfg-modelRoutingMode button[data-value="desktop_auto"]');
  if (desktopBtn) {
    desktopBtn.title = isMac
      ? 'macOS 桌面端自动切换主模型与思考力度'
      : '仅支持 macOS 桌面端（当前平台不可用）';
  }

  const bar = document.getElementById('desktop-status-bar');
  if (!bar) return;
  const showDesktopBar = rawMode === 'desktop_auto' || rawMode === 'desktop_draft';
  bar.classList.toggle('hidden', !showDesktopBar);
  if (!showDesktopBar) return;

  if (desktopStatus && !desktopStatus.supported) {
    bar.textContent = `当前平台 (${desktopStatus.platform || '非 macOS'}) 不支持桌面 UI 自动切换，建议改用「按需升档」或「仅子 Agent」。`;
    return;
  }
  const parts = [];
  parts.push(desktopStatus?.driverInstalled ? 'CuaDriver 已就绪' : '未检测到 CuaDriver.app');
  if (desktopStatus?.accessibilityTrusted === true) {
    parts.push('辅助功能已授权');
  } else if (desktopStatus?.accessibilityTrusted === false) {
    parts.push('待授辅助功能权限');
  } else {
    parts.push('权限待首次运行确认');
  }
  if (desktopStatus?.lastSubmitStatus) {
    const ms = typeof desktopStatus.lastSubmitMs === 'number' ? ` (${desktopStatus.lastSubmitMs}ms)` : '';
    parts.push(`最近提交：${desktopStatus.lastSubmitStatus}${ms}`);
  } else if (desktopStatus?.lastPreselectStatus) {
    const ms = typeof desktopStatus.lastPreselectMs === 'number' ? ` (${desktopStatus.lastPreselectMs}ms)` : '';
    parts.push(`最近预选：${desktopStatus.lastPreselectStatus}${ms}`);
  }
  bar.textContent = `macOS 选型状态 · ${parts.join(' · ')}`;
}

function renderTaskNavigatorResult(advice) {
  currentNavAdvice = advice || null;
  const box = document.getElementById('nav-result');
  const statusEl = document.getElementById('nav-status');
  if (!box) return;
  if (!advice) {
    box.classList.add('hidden');
    return;
  }
  if (statusEl) statusEl.textContent = '';
  const cmdEl = document.getElementById('nav-cmd-badge');
  if (cmdEl) cmdEl.textContent = advice.commandLabel || '直接发送（无需斜杠命令）';
  const modelEl = document.getElementById('nav-model-badge');
  if (modelEl) {
    const modelText =
      advice.model === '保持当前' ? '保持当前模型' : `${advice.model} · ${advice.effort || ''}`;
    modelEl.textContent = modelText.replace(/\s*·\s*$/, '');
  }
  const autoEl = document.getElementById('nav-auto-badge');
  if (autoEl) {
    if (advice.model && advice.model !== '保持当前') {
      autoEl.classList.remove('hidden');
      autoEl.className = `pill-badge ${advice.autoHandled ? 'pill-ok' : ''}`;
      autoEl.textContent = advice.autoHandled ? '当前模式自动切换' : '建议手选档位';
    } else {
      autoEl.classList.add('hidden');
    }
  }
  const reasonEl = document.getElementById('nav-reason');
  if (reasonEl) reasonEl.textContent = advice.reason || '';
  const actionEl = document.getElementById('nav-action');
  if (actionEl) {
    const alt = advice.altCommand ? `（备选命令：${advice.altCommand}）` : '';
    actionEl.textContent = `${advice.action || ''}${alt}`;
  }
  const tipsEl = document.getElementById('nav-tips');
  if (tipsEl) {
    const tips = [
      ...(advice.warning ? [advice.warning] : []),
      ...(Array.isArray(advice.sessionTips) ? advice.sessionTips : []),
    ];
    tipsEl.classList.toggle('hidden', tips.length === 0);
    tipsEl.textContent = tips.join(' ｜ ');
  }
  const copyPrefixedBtn = document.getElementById('nav-copy-prefixed');
  if (copyPrefixedBtn) {
    copyPrefixedBtn.textContent = advice.command ? `复制 ${advice.command} + 任务` : '复制任务文本';
  }
  const copyCmdBtn = document.getElementById('nav-copy-cmd');
  if (copyCmdBtn) {
    copyCmdBtn.classList.toggle('hidden', !advice.command);
    if (advice.command) copyCmdBtn.textContent = `仅复制 ${advice.command}`;
  }
  box.classList.remove('hidden');
}

async function analyzeTaskNavigation() {
  const input = document.getElementById('nav-task-input');
  const statusEl = document.getElementById('nav-status');
  const btn = document.getElementById('nav-analyze-btn');
  const draft = (input?.value || '').trim();
  if (!draft) {
    renderTaskNavigatorResult(null);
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
      renderTaskNavigatorResult(null);
      if (statusEl) statusEl.textContent = res?.content?.[0]?.text || '分析失败，请精简文本后重试。';
      return;
    }
    renderTaskNavigatorResult(res.structuredContent);
  } catch (err) {
    if (seq === navReqSeq) {
      renderTaskNavigatorResult(null);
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
        // Only app-initiated refreshes may retain this view's opening result.
        // A new ontoolresult always replaces the view, even without a root.
        const data = res.structuredContent;
        const { activeConversationId: id, panelBinding, sessions } = currentDashboard || {};
        const turn = rows => rows?.find(s => s.conversationId === id)?.sessionAdvice?.turnKey;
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

function formatCompactTokens(num) {
  const n = Number(num) || 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function renderWeeklyAudit(payload) {
  const report = payload?.report;
  const markdown = payload?.markdown || '';
  if (!report || !report.summary) return;
  currentWeeklyAuditMarkdown = markdown;
  const s = report.summary;

  document.getElementById('weekly-audit-kpis')?.classList.remove('hidden');
  document.getElementById('weekly-audit-drawer')?.classList.remove('hidden');
  document.getElementById('btn-copy-weekly-audit')?.classList.remove('hidden');

  const cacheEl = document.getElementById('wa-cache-rate');
  if (cacheEl) cacheEl.textContent = `${s.overallCacheHitRatePct ?? 0}%`;
  const baseEl = document.getElementById('wa-baseline');
  if (baseEl) baseEl.textContent = formatCompactTokens(s.avgFirstTurnBaselineTokens);
  const xhighEl = document.getElementById('wa-xhigh-share');
  if (xhighEl) xhighEl.textContent = `${s.xhighCallSharePct ?? 0}%`;
  const sfEl = document.getElementById('wa-switches-fails');
  if (sfEl) sfEl.textContent = `${s.midSessionModelSwitches ?? 0} / ${s.failedCommandEvents ?? 0}`;

  const hintEl = document.getElementById('weekly-audit-hint');
  if (hintEl) {
    if (report.scanErrors?.length) {
      hintEl.textContent = `已统计 ${s.activeSessions ?? 0} 个会话（部分日志目录受限，可在终端运行 pilot_cli.py --weekly-audit 查看全量）。`;
    } else {
      hintEl.textContent = `近 ${report.window?.days ?? 7} 天共扫描 ${s.activeSessions ?? 0} 个会话（${s.mainSessions ?? 0} 主 / ${s.subagentSessions ?? 0} 子），${s.totalPlannerCalls ?? 0} 次调用。`;
    }
  }

  const mdEl = document.getElementById('weekly-audit-markdown');
  if (mdEl) mdEl.textContent = markdown;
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
      renderWeeklyAudit(res.structuredContent);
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
      renderTaskNavigatorResult(null);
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
    renderTaskNavigatorResult(null);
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
    if (currentDashboard) renderAuditLogs(currentDashboard.auditLogs || []);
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
