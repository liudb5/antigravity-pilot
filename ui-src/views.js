// 控制面板列表、审计日志、离线隐私、模型路由、任务导航与周报视图渲染模块。

import {
  ACTION_META,
  MODEL_ROUTING_MODE_META,
  UNGROUPED_PROJECT,
  formatAuditTime,
  formatBytes,
  formatCompactTokens,
  formatRelativeTime,
  syncSegmentValue,
} from './constants.js';
import {
  confirmAction,
  selectReview,
  sessionCompactLabel,
  sessionDisplayTitle,
  sessionTooltip,
  shortSessionId,
} from './delivery.js';

export function renderTagList(containerId, items, configKey, { onRemove }) {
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
      onRemove(configKey, item);
    });
    tag.append(text, btn);
    container.appendChild(tag);
  }
}

function renderProjectFilters(sessions, ctx) {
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
  let activeFilter = ctx.getProjectFilter();
  if (counts.size === 0 || groupCount < 2) {
    ctx.setProjectFilter('all');
    bar.classList.add('hidden');
    return;
  }
  if (
    activeFilter !== 'all' &&
    activeFilter !== UNGROUPED_PROJECT &&
    !counts.has(activeFilter)
  ) {
    activeFilter = 'all';
    ctx.setProjectFilter('all');
  }
  if (activeFilter === UNGROUPED_PROJECT && ungroupedCount === 0) {
    activeFilter = 'all';
    ctx.setProjectFilter('all');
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
    btn.className = `filter-pill${activeFilter === item.key ? ' active' : ''}`;
    btn.dataset.projectFilter = item.key;
    btn.textContent = item.label;
    btn.addEventListener('click', () => {
      ctx.setProjectFilter(item.key);
      ctx.rerenderSessions();
    });
    bar.appendChild(btn);
  }
}

export function renderSessions(sessions, activeConvId = null, ctx) {
  const container = document.getElementById('sessions-list');
  if (!container) return;
  renderProjectFilters(sessions || [], ctx);
  container.replaceChildren();
  if (!sessions || sessions.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = '暂无活跃本地会话记录';
    container.appendChild(empty);
    return;
  }

  const activeFilter = ctx.getProjectFilter();
  const filtered = sessions.filter((sess) => {
    if (activeFilter === 'all') return true;
    const proj = String(sess.projectName || '').trim();
    if (activeFilter === UNGROUPED_PROJECT) return !proj;
    return proj === activeFilter;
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
    handoffBtn.addEventListener('click', () => ctx.onExportHandoff(rawId));
    actions.appendChild(handoffBtn);

    if (locked) {
      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button';
      unlockBtn.className = 'btn btn-xs btn-warning';
      unlockBtn.textContent = '解锁';
      unlockBtn.addEventListener('click', () => ctx.onUnlock(rawId));
      actions.appendChild(unlockBtn);
    }

    const review = document.createElement('button');
    review.type = 'button';
    review.className = 'btn btn-xs btn-secondary';
    review.textContent = '验收';
    review.addEventListener('click', () => {
      selectReview(rawId);
      ctx.onSwitchTab('verify');
    });

    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'btn btn-xs btn-danger-ghost';
    remove.textContent = '清理';
    const confirmLabel = sessionCompactLabel(sess);
    remove.addEventListener('click', () =>
      confirmAction(
        '清理此会话？',
        `移除 ${confirmLabel} 的 Pilot 状态、锁与审计记录。保留宿主对话和项目文件。`,
        '确认清理',
        async () => {
          if (await ctx.onClearSession(rawId)) {
            document.getElementById('handoff-preview-box').classList.add('hidden');
            document.getElementById('handoff-preview-text').textContent = '';
          }
        }
      )
    );
    actions.append(review, remove);
    foot.append(meta, actions);

    card.append(head, titleEl, foot);
    container.appendChild(card);
  }
}

export function renderAuditLogs(logs, currentAuditFilter = 'all') {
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

export function renderPrivacy(privacy) {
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

export function renderModelRoutingControl(cfg, desktopStatus) {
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

export function renderTaskNavigatorResult(advice) {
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

export function renderWeeklyAudit(payload) {
  const report = payload?.report;
  const markdown = payload?.markdown || '';
  if (!report || !report.summary) return null;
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
  return markdown;
}
