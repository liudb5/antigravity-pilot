// Only DOM text nodes receive host data. Keep the exported report in the panel.
const get = id => document.getElementById(id);
const statuses = {
  passed: '通过', failed: '失败', unknown: '结果不明', stale: '已过期', untested: '未执行',
  blocked: '阻塞', needs_human_review: '待人工核对', pending: '待执行', not_applicable: '不适用',
};

function formatEvidenceTime(ts) {
  if (!Number.isInteger(ts) || ts <= 0) return '无证据时间';
  const dt = new Date(ts * 1000);
  if (Number.isNaN(dt.getTime())) return '无证据时间';
  const pad = n => String(n).padStart(2, '0');
  return `${pad(dt.getUTCMonth() + 1)}-${pad(dt.getUTCDate())} ${pad(dt.getUTCHours())}:${pad(dt.getUTCMinutes())} UTC`;
}
let selected = '';
let current = null;

function node(tag, cls, text) {
  const el = document.createElement(tag);
  el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}

function line(label, value, status = '') {
  const row = node('div', 'review-row');
  row.append(node('span', 'review-label', label), node('span', 'review-value ' + status, value));
  return row;
}

export function shortSessionId(rawId) {
  const id = String(rawId || 'default');
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(id)) return id.slice(0, 8);
  return id.length > 14 ? `${id.slice(0, 12)}…` : id;
}

export function sessionDisplayTitle(sess) {
  const title = String(sess?.title || '').trim();
  if (title) return { text: title, isFallback: false };
  const preview = Array.isArray(sess?.editedPreview) ? sess.editedPreview.filter(Boolean) : [];
  if (preview.length > 0) {
    const count = Number(sess?.editedCount || preview.length);
    if (count > 1) {
      return { text: `修改 ${preview[0]} 等 ${count} 个文件`, isFallback: true };
    }
    return { text: `修改 ${preview[0]}`, isFallback: true };
  }
  const rawId = String(sess?.conversationId || 'default');
  return { text: rawId.length > 22 ? `${rawId.slice(0, 20)}…` : rawId, isFallback: true };
}

export function sessionCompactLabel(sess, { prefix = '' } = {}) {
  const rawId = String(sess?.conversationId || 'default');
  const proj = String(sess?.projectName || '').trim();
  const { text, isFallback } = sessionDisplayTitle(sess);
  const shortId = shortSessionId(rawId);
  const parts = [];
  if (prefix) parts.push(prefix);
  if (proj) parts.push(`[${proj}]`);
  const clipped = text.length > 34 ? `${text.slice(0, 33)}…` : text;
  if (!isFallback || clipped !== rawId) {
    parts.push(clipped);
    if (!clipped.includes(shortId) && clipped !== rawId) {
      parts.push(`(${shortId})`);
    }
  } else {
    parts.push(rawId);
  }
  return parts.join(' ');
}

export function sessionTooltip(sess) {
  const rawId = String(sess?.conversationId || 'default');
  const proj = String(sess?.projectName || '').trim();
  const full = String(sess?.titleFull || sess?.title || '').trim();
  const surface = String(sess?.surface || '').trim();
  const lines = [];
  if (proj) lines.push(`项目：${proj}`);
  if (full) lines.push(`对话：${full}`);
  if (surface) lines.push(`来源：${surface}`);
  lines.push(`ID：${rawId}`);
  return lines.join('\n');
}

export function confirmAction(title, detail, label, onAccept) {
  const dialog = get('confirm-dialog');
  get('confirm-title').textContent = title;
  get('confirm-body').textContent = detail;
  get('confirm-ok').textContent = label;
  dialog.returnValue = '';
  dialog.onclose = () => { if (dialog.returnValue === 'ok') onAccept(); };
  dialog.showModal();
}

function summary(el, session) {
  el.replaceChildren();
  const checks = session?.verification || [];
  const failed = checks.filter(c => c.status === 'failed').length;
  const passed = checks.filter(c => c.status === 'passed').length;
  const pending = checks.filter(c => c.blocking && c.status !== 'failed').length;
  const issues = session?.findings?.length || 0;
  const relStatus = session?.scopes?.release?.status;
  let title = session ? '尚无校验记录' : '等待首次会话';
  let hint = session ? '完成修改并运行项目检查后，在这里核对结果。' : '在 Antigravity 中开始任务后，点击上方刷新。';
  let tone = '';
  if (checks.length) {
    title = failed ? '有检查失败' : pending || !passed ? '等待复验' : issues ? '测试变更待复核' : '已记录检查通过';
    tone = failed ? 'failed' : pending || !passed || issues ? 'stale' : 'passed';
    hint = [passed + ' 项通过', failed && failed + ' 项失败', pending && pending + ' 项待验证',
      issues && issues + ' 条测试变更提示',
      relStatus && relStatus !== 'passed' && '发布：' + (statuses[relStatus] || relStatus),
    ].filter(Boolean).join('  ·  ');
  }
  if (session?.recovered) {
    title = '会话状态已恢复';
    hint = '部分快照数据丢失，请核对审批与测试结果。';
    tone = 'stale';
  }
  const top = node('div', 'proof-head');
  top.append(node('strong', 'proof-title ' + tone, title));
  if (session) top.append(node('code', 'rev-chip', 'r' + session.revision));
  el.append(top);
  if (checks.length) {
    const meter = node('div', 'proof-meter');
    meter.setAttribute('aria-hidden', 'true');
    checks.forEach(c => meter.append(node('i', c.status)));
    el.append(meter);
  }
  el.append(node('span', 'proof-hint', hint));
}

function selectedSession() {
  return current?.sessions?.find(s => s.conversationId === selected);
}

function refreshVerification() {
  const session = selectedSession();
  const checks = session?.verification || [];
  const findings = session?.findings || [];
  get('btn-report').disabled = !session;
  get('report-box').classList.add('hidden');
  get('report-text').textContent = '';
  summary(get('verify-proof'), session);
  const scopeBox = get('scope-list');
  if (scopeBox) {
    const scopes = session?.scopes;
    const scopeRows = [];
    if (scopes) {
      for (const key of ['development', 'delivery', 'release']) {
        const layer = scopes[key];
        if (!layer) continue;
        const row = line(`${layer.label}范围 · ${layer.summaryText || ''}`, statuses[layer.status] || layer.status, layer.status);
        const meta = [
          layer.configSource && `来源 ${layer.configSource}`,
          layer.revision != null && `r${layer.revision}`,
          formatEvidenceTime(layer.checkedAt),
        ].filter(Boolean).join(' · ');
        row.firstChild.append(node('small', '', meta));
        if (Array.isArray(layer.gaps) && layer.gaps.length) {
          row.firstChild.append(node('small', 'scope-gap', `缺口：${layer.gaps.slice(0, 3).join('；')}`));
        }
        scopeRows.push(row);
      }
    }
    const br = session?.blindReview;
    if (br && br.status && br.status !== 'not_applicable') {
      const brStatus = br.status;
      const brRow = line('完工独立盲审', statuses[brStatus] || brStatus, brStatus);
      const brMeta = [
        br.planId && `计划 ${br.planId}`,
        br.revision != null && `r${br.revision}`,
        br.purpose && `目的 ${br.purpose}`,
        br.legacy && '仅历史布尔标记',
        br.unresolvedCount > 0 && `未决项 ${br.unresolvedCount}`,
      ].filter(Boolean).join(' · ');
      if (brMeta) brRow.firstChild.append(node('small', '', brMeta));
      scopeRows.push(brRow);
    }
    scopeBox.replaceChildren(...scopeRows);
  }
  const rows = checks.map(check => {
    const row = line(check.name, statuses[check.status], check.status);
    const details = [check.required ? '必需' : '已观察', check.revision != null && 'r' + check.revision,
      check.exitCode != null && '退出码 ' + check.exitCode, check.priorFailure && '此前失败',
      check.checkedAt && formatEvidenceTime(check.checkedAt)];
    row.firstChild.prepend(node('small', '', details.filter(Boolean).join(' · ')));
    return row;
  });
  get('check-list').replaceChildren(...rows);
  const warnings = findings.slice().reverse().map(f => {
    const row = line(f.files.join('、'), f.level === 'unknown' ? '无法判断' : '需复核', 'stale');
    const details = f.level === 'unknown' ? '缺少修改前内容' : [
      f.addedSkip && '新增跳过 ' + f.addedSkip, f.droppedAssert && '减少断言 ' + f.droppedAssert,
      f.removedTests && '移除用例 ' + f.removedTests, f.changedExpectations && '预期变化 ' + f.changedExpectations,
    ].filter(Boolean).join(' · ');
    row.firstChild.append(node('small', '', details));
    return row;
  });
  get('finding-list').replaceChildren(...(warnings.length ? warnings :
    [node('p', 'control-desc', '暂无需要复核的测试变更。')]));
  const diagBox = get('diag-list');
  if (diagBox) {
    const diag = session?.diagnostics;
    const diagRows = [];
    if (diag && diag.current) {
      const cur = diag.current;
      const pos = cur.lastCheckedPosition || {};
      const gaps = Array.isArray(cur.windowGaps) ? cur.windowGaps : [];
      const curRow = line(`当前修订 r${cur.revision}`, `待办 ${cur.todoCount || 0} 项`, (cur.todoCount || 0) > 0 ? 'stale' : 'passed');
      curRow.firstChild.append(node('small', '', `核对 step=${pos.step ?? '未知'} seq=${pos.seq ?? '未知'} · 缺口：${gaps.length ? gaps.join('、') : '无'}`));
      diagRows.push(curRow);
      const latest = diag.latest;
      if (latest && latest.factKind) {
        const fact = latest.fact || {};
        const susp = latest.suspected || {};
        const fRow = line(`事实：${latest.factKind} (${fact.stage || ''})`, fact.rawStatus || 'unknown', latest.blocking ? 'failed' : 'passed');
        fRow.firstChild.append(node('small', '', `退出码 ${fact.exitCode ?? '无'} · 推测(${susp.status || 'none'})：${susp.cause || '无'}`));
        diagRows.push(fRow);
      }
      const hist = Array.isArray(diag.historical) ? diag.historical : [];
      if (hist.length) {
        const hSummary = hist.slice(0, 3).map(h => `r${h.revision}(${h.todoCount || 0})`).join(' · ');
        const hRow = line(`历史修订保留 ${hist.length} 个`, hSummary, 'stale');
        diagRows.push(hRow);
      }
    }
    diagBox.replaceChildren(...(diagRows.length ? diagRows :
      [node('p', 'control-desc', '暂无诊断归因记录。')]));
  }
  const receiptBox = get('receipt-list');
  if (receiptBox) {
    const rs = session?.receiptSummary;
    const rsRows = [];
    if (rs && rs.receiptState) {
      const rsLabels = {
        not_received: '尚未收到',
        reconciled_with_issue: '已核销但有问题',
        certified: '通过认证',
      };
      const rsTone = rs.receiptState === 'certified' ? 'passed' : (rs.receiptState === 'not_received' ? 'stale' : 'failed');
      const bi = rs.buildIdentity || {};
      const stateRow = line('回执三态', rsLabels[rs.receiptState] || rs.receiptState, rsTone);
      stateRow.firstChild.append(node('small', '', `版本 ${bi.version || '未知'} · 构建 ${(bi.buildDigest || '').slice(0, 12) || '未知'} · 执行 ${rs.executionCount || 0} 次`));
      rsRows.push(stateRow);
      const dispRow = line(`派发账本 ${rs.dispatchCount || 0}`, `活跃 ${rs.activeDispatchCount || 0} · 未知 ${rs.unknownDispatchCount || 0} · 冲突 ${rs.conflictCount || 0} · 取消 ${rs.cancelledCount || 0}`, (rs.conflictCount || rs.unknownDispatchCount) ? 'failed' : (rs.activeDispatchCount ? 'stale' : 'passed'));
      const adv = rs.reuseAdvice || {};
      const recAct = rs.recoveryAction || 'allow_new';
      dispRow.firstChild.append(node('small', '', `恢复：${recAct} · 仅查询 ${rs.queryOnlyCount || 0} 条 · 复用建议：${adv.advice || 'rerun'}（skipEnforced=false）`));
      rsRows.push(dispRow);
    }
    receiptBox.replaceChildren(...(rsRows.length ? rsRows :
      [node('p', 'control-desc', '暂无构建与回执记录。')]));
  }
}

export function selectReview(id) {
  selected = id;
  get('verify-session').value = id;
  refreshVerification();
}

export function renderDelivery(data, relativeTime) {
  const followCurrent = !current || selected === current.activeConversationId;
  current = data;
  const sessions = data.sessions || [];
  const active = sessions.find(s => s.conversationId === data.activeConversationId);
  const session = active || sessions[0];
  get('home-context').textContent = active ? '当前会话' : '最近会话';
  const homeEl = get('home-session');
  homeEl.textContent = session
    ? sessionCompactLabel(session) + '  ·  ' + relativeTime(session.updatedAt)
    : '尚未记录本地操作';
  homeEl.title = session ? sessionTooltip(session) : '';
  summary(get('home-proof'), session);
  const picker = get('verify-session');
  picker.disabled = !sessions.length;
  picker.replaceChildren(
    ...sessions.map(s => new Option(
      sessionCompactLabel(s, { prefix: s === active ? '当前 ·' : '' }),
      s.conversationId
    ))
  );
  if (!sessions.length) picker.add(new Option('暂无本地会话', ''));
  if (followCurrent || !selectedSession()) selected = session?.conversationId || '';
  selectReview(selected);
  const cfg = data.config;
  const route = {auto:'自动路由', plan_first:'规划优先', guard_only:'仅安全护栏'};
  const gate = {deny:'硬锁写', force_ask:'弹窗确认', off:'关闭'};
  get('home-controls').replaceChildren(
    line('全局路由', route[cfg.routingMode] + (session?.route ? '  ·  ' + session.route : '')),
    line('交付测试门禁', cfg.deliveryTestGate ? '开启' : '关闭', cfg.deliveryTestGate ? 'passed' : ''),
    line('熔断保护', gate[cfg.circuitBreakerMode]),
    line('省额保缓存', cfg.quotaSaverMode ? '开启' : '关闭'));
  const logs = (data.auditLogs || []).slice(0, 3).map(entry => {
    const row = node('div', 'activity-row');
    row.append(node('time', '', entry.ts.slice(11, 16) + ' UTC'), node('span', '', entry.reason));
    return row;
  });
  get('home-log').replaceChildren(...(logs.length ? logs : [node('span', 'control-desc', '尚无本地审计事件。')]));
}

export function bindDelivery(app, showToast, switchTab, refresh, updateConfig) {
  document.querySelectorAll('[data-open]').forEach(btn => btn.addEventListener('click', () => {
    if (btn.dataset.open === 'verify') selectReview(current?.sessions?.[0]?.conversationId || '');
    switchTab(btn.dataset.open);
  }));
  get('verify-session').addEventListener('change', e => selectReview(e.target.value));
  get('btn-refresh').addEventListener('click', async () => {
    get('btn-refresh').disabled = true;
    try { if (await refresh()) showToast('本地状态已更新'); }
    finally { get('btn-refresh').disabled = false; }
  });
  get('btn-save-days').addEventListener('click', () => {
    const days = get('cfg-auditRetentionDays').valueAsNumber;
    if (!Number.isInteger(days) || days < 1 || days > 90) return showToast('请输入 1 至 90 的整数', true);
    const save = () => updateConfig({auditRetentionDays: days});
    if (days < (current?.config?.auditRetentionDays ?? 7)) {
      confirmAction('缩短审计保留期？', '下次记录事件时将移除超过 ' + days + ' 天的历史记录。', '确认调整', save);
    } else save();
  });
  get('btn-save-required').addEventListener('click', () => {
    const requiredChecks = get('cfg-requiredChecks').value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
    if (requiredChecks.some(v => v.includes('[已隐藏]'))) return showToast('请移除敏感参数后重新保存', true);
    updateConfig({requiredChecks}, '已更新必需检查，下一次校验时生效');
  });
  get('btn-report').addEventListener('click', async () => {
    const id = selected;
    try {
      const result = await app.callServerTool({name: 'pilot_export_verification', arguments: {conversationId: id}});
      if (id !== selected) return;
      if (!result?.structuredContent?.markdown) throw new Error('缺少报告内容');
      get('report-text').textContent = result.structuredContent.markdown;
      get('report-box').classList.remove('hidden');
    } catch { showToast('无法导出验收报告，请刷新会话', true); }
  });
  get('btn-copy-report').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(get('report-text').textContent); showToast('已复制验收报告'); }
    catch { showToast('剪贴板受限，请选中报告文字复制', true); }
  });
  get('btn-close-report').addEventListener('click', () => get('report-box').classList.add('hidden'));
}
