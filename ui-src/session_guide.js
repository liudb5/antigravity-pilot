// 新会话续接与跨会话迁移导航状态机。
// 预览严格绑定单次宿主确认的会话、回合与草稿；仅显式点击才能触发，不轮询原生输入框。

export function createSessionGuide({ app, showToast }) {
  const el = (name) => document.getElementById('guide-' + name);
  const titles = { stay: '留在当前会话', compact: '建议压缩上下文', handoff: '建议带摘要续接', new: '建议新开会话' };
  const modes = { remind: '仅提醒', assist: '智能辅助', auto: '自动续接' };
  const policy = {
    remind: '只给出建议和可复制的消息，不会发送。',
    assist: '预览后由你点击发送，在同一项目启动后台会话。',
    auto: '可为一条独立任务授权等待，当前回合正常完成后自动新建并发送。离开总览、关闭面板或等待 15 分钟后取消。',
  };
  let source;
  let preview;
  let timer;
  let deadline = 0;
  let version = 0;
  let sending = false;

  const status = (text) => {
    el('status').textContent = text;
  };
  const visible = () => !document.hidden && document.getElementById('tab-home').classList.contains('active');

  // Antigravity 2.43.1+ (2.x) 明确支持 target:new 与会话 ID 回执；仅凭通用 ui/message 可能误发到当前线程
  const isSupportedDesktopVersion = (ver) => {
    const match = typeof ver === 'string' && /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(ver);
    if (!match) return false;
    const [major, minor, patch] = match.slice(1).map(Number);
    return major === 2 && (minor > 43 || (minor === 43 && patch >= 1));
  };
  const desktopBridge = () => app.getHostVersion()?.version === '1.0.0' && Boolean(source?.panelBinding);
  const supported = (proof = preview) => {
    const host = app.getHostVersion();
    return Boolean(
      app.getHostCapabilities()?.message &&
      /^(?:google )?antigravity(?: app)?$/i.test(host?.name) &&
      (isSupportedDesktopVersion(host.version) ||
        (desktopBridge() && isSupportedDesktopVersion(proof?.desktopVersion)))
    );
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
    const active = data.sessions?.find((s) => s.conversationId === data.activeConversationId);
    const advice = active?.sessionAdvice;
    const mode = data.config.sessionMode;
    const id = active?.conversationId;
    const turnKey = advice?.turnKey;
    const panelBinding = data.panelBinding;
    if (source?.conversationId !== id || source?.turnKey !== turnKey || source?.panelBinding !== panelBinding) {
      collapse();
      el('task').value = '';
    } else if (source?.mode !== mode) {
      reset();
    }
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
    const result = await app.callServerTool({
      name: 'pilot_session_transition',
      arguments: { ...source, operation, ...extra, ...(desktopBridge() ? { desktopBridge: true } : {}) },
    });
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
    el('model').textContent =
      '本地导航建议  ' +
      [advisor.model, advisor.effort, advisor.mode].join(' · ') +
      '（' +
      advisor.source +
      '）。' +
      (advisor.warning || '');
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
        const reply = await app.sendMessage(
          {
            role: 'user',
            content: [{ type: 'text', text }],
            _meta: { 'com.google.antigravity/message': { target: 'new' } },
          },
          { timeout: 15000 }
        );
        const cid = reply?._meta?.['com.google.antigravity/message']?.conversationId;
        if (reply?.isError) note = '宿主拒绝了请求，请核对项目侧栏。不会自动重试。';
        else if (typeof cid === 'string' && /^[\w-]{1,80}$/.test(cid) && cid !== origin) {
          note = '宿主返回新会话 ID ' + cid + '，请在项目侧栏核对。';
        }
      } catch {
        // 超时或异常时绝不回退发送到当前会话
      }
      if (seq === version) {
        el('task').value = '';
        reset(note);
      } else {
        showToast(note);
      }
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
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) leave();
  });
  window.addEventListener('pagehide', leave);
  for (const name of ['copy', 'compact']) {
    el(name).onclick = async () => {
      const text = name === 'compact' ? '/compact' : el('message').textContent;
      try {
        await navigator.clipboard.writeText(text);
        showToast(name === 'compact' ? '已复制 /compact，请在当前会话粘贴执行' : '已复制新会话消息');
      } catch {
        showToast(name === 'compact' ? '请手动输入 /compact' : '请直接选中预览内容复制', true);
      }
    };
  }
  return { render, leave };
}
