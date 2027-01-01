// Browser integration test. Only the parent host is simulated. Hooks, stdio and HTML are real.
import { chromium } from 'playwright-core';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), 'pilot-ui-'));
const options = {cwd: root, env: {...process.env, HOME: scratch, PYTHONDONTWRITEBYTECODE: '1'}};
const python = process.env.PYTHON || 'python3';
const host = spawn(python, ['mcp/server.py', '--data-dir', scratch], options);
const calls = new Map();
let serial = 0;
createInterface({input: host.stdout}).on('line', line => {
  const response = JSON.parse(line);
  calls.get(response.id)?.(response);
  calls.delete(response.id);
});
host.stderr.pipe(process.stderr);

function rpc(method, params) {
  const id = ++serial;
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('No MCP response for ' + method)), 8000);
    calls.set(id, response => { clearTimeout(timeout); resolve(response); });
    host.stdin.write(JSON.stringify({jsonrpc:'2.0', id, method, params}) + '\n');
  });
}

const requests = [];
const errors = [];
let current = 'checkout-revision-28';
let appCallsHaveRoot = true;
let previewDesktop = '';
const shots = process.env.PILOT_SCREENSHOTS;
let browser;
let listGate = null;
const completedCases = [];
function recordCase(id) {
  assert.ok(/^[a-z0-9][a-z0-9:_-]*$/.test(id), 'Invalid case id: ' + id);
  assert.ok(!completedCases.includes(id), 'Duplicate case id: ' + id);
  completedCases.push(id);
}

async function expectSoon(check, timeout = 4000) {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeout) throw new Error('Condition not met in time');
    await new Promise(resolve => setTimeout(resolve, 20));
  }
}

async function open(page, html, theme, hostVersion = '2.43.1') {
  await page.setContent('<style>body{margin:0}iframe{width:100%;height:100%;border:0;display:block}</style><iframe title="Pilot"></iframe>');
  await page.evaluate(({html, theme, hostVersion}) => {
    const frame = document.querySelector('iframe');
    window.sentTasks = [];
    window.dropReceipt = false;
    window.onmessage = async ({source, data}) => {
      if (source !== frame.contentWindow || data.id === undefined) return;
      const base = {jsonrpc: '2.0', id: data.id};
      if (data.method === 'ui/initialize') {
        source.postMessage({...base, result: {protocolVersion: data.params.protocolVersion,
          hostInfo:{name:'Antigravity', version:hostVersion}, hostCapabilities:{serverTools:{}, message:{text:{}}},
          hostContext:{theme, displayMode:'inline'}}}, '*');
      } else if (data.method === 'ui/message') {
        window.sentTasks.push(data.params);
        const result = window.dropReceipt ? {} : {_meta:{'com.google.antigravity/message':{conversationId:'child-42'}}};
        source.postMessage({...base, result}, '*');
      } else if (data.method === 'tools/call') {
        const response = await window.pilotTestRpc(data.params);
        source.postMessage({...response, id: data.id}, '*');
      } else source.postMessage({...base, result:{}}, '*');
    };
    frame.srcdoc = html;
  }, {html, theme, hostVersion});
  const view = page.frameLocator('iframe');
  await view.locator('#privacy-status-text').filter({hasText:/已审/}).waitFor();
  const themeState = await view.locator('html').evaluate(el => ({
    dataTheme: el.getAttribute('data-theme'),
    colorScheme: getComputedStyle(el).colorScheme,
  }));
  assert.equal(themeState.dataTheme, theme, 'Expected iframe html data-theme=' + theme + ', got ' + themeState.dataTheme);
  assert.equal(themeState.colorScheme, theme, 'Expected iframe computed colorScheme=' + theme + ', got ' + themeState.colorScheme);
  return view;
}

try {
  browser = await chromium.launch({channel:'chrome', headless:true});
  const page = await browser.newPage({viewport:{width:420, height:860}, colorScheme:'light', reducedMotion:'reduce'});
  page.setDefaultTimeout(6000);
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text().slice(0, 140)); });
  await page.route(/^https?:/, route => { requests.push(route.request().url()); route.abort(); });
  await page.exposeFunction('pilotTestRpc', async params => {
    // 可控闸门：挂起首个列表规则请求，模拟保存响应尚未返回时继续添加规则
    const args = params.arguments || {};
    if (listGate && params.name === 'pilot_update_config' && (args.listOp || args.patch?.sensitivePathAllowlist)) {
      listGate.seen.push(args.listOp?.value ?? args.patch.sensitivePathAllowlist);
      if (listGate.seen.length === 1) await listGate.wait;
    }
    if (!appCallsHaveRoot) {
      const response = await rpc('tools/call', params);
      // Simulate a signed desktop at preview only. The real stdio server
      // must still reject the claim when launched by this Node test process.
      if (previewDesktop && params.name === 'pilot_session_transition' && args.operation === 'preview'
          && args.desktopBridge === true) {
        response.result.structuredContent.desktopVersion = previewDesktop;
      }
      return response;
    }
    return rpc('tools/call', {
      ...params, _meta:{'antigravity.google/root_conversation_id':current}
    });
  });
  const response = await rpc('resources/read', {uri:'ui://agy-pilot/panel.html'});
  const html = response.result.contents[0].text;
  let view = await open(page, html, 'light');
  assert.match(await view.locator('#home-proof').innerText(), /首次会话/);
  recordCase('theme:light');
  recordCase('interaction:first-session-and-privacy-ready');
  // 无活跃会话时即可直接使用首页常驻「发前任务导航」
  await view.locator('#nav-task-input').fill('重构支付模块架构并给出回滚方案');
  await view.locator('#nav-analyze-btn').click();
  await view.locator('#nav-result').waitFor();
  assert.match(await view.locator('#nav-cmd-badge').innerText(), /\/plan/);
  assert.match(await view.locator('#nav-model-badge').innerText(), /Gemini Helium · 高/);
  await view.locator('#nav-task-input').fill('把三个互不依赖的独立模块并行开发出来');
  await view.locator('#nav-analyze-btn').click();
  await view.locator('#nav-cmd-badge').filter({hasText: '/swarm'}).waitFor();
  await view.locator('#nav-clear-btn').click();
  assert.ok(await view.locator('#nav-result').isHidden());
  recordCase('interaction:pre-send-task-navigator-without-session');
  // 调度页单一 4 档 modelRoutingMode 切换与持久化
  await view.locator('[data-tab=modes]').click();
  await view.locator('#cfg-modelRoutingMode [data-value=pilot_deep]').click();
  await view.locator('#tag-modelRoutingMode').filter({hasText: '按需升档'}).waitFor();
  await view.locator('#cfg-modelRoutingMode [data-value=desktop_auto]').click();
  await view.locator('#desktop-status-bar').waitFor({state: 'visible'});
  const modeCfg = (await rpc('tools/call', {name:'pilot_get_dashboard', arguments:{}}))
    .result.structuredContent.config;
  assert.equal(modeCfg.modelRoutingMode, 'desktop_auto');
  assert.equal(modeCfg.desktopMainRouting, true);
  assert.equal(modeCfg.desktopSubmitRouting, true);
  await view.locator('#cfg-modelRoutingMode [data-value=off]').click();
  await view.locator('#tag-modelRoutingMode').filter({hasText: '关闭'}).waitFor();
  await view.locator('[data-tab=home]').click();
  recordCase('interaction:model-routing-mode-4-tier-switch');
  execFileSync(python, ['-c', `
import sys
from hooks.engine import process_hook_event as run
from hooks.config import save_config
data = sys.argv[1]
save_config({"deliveryTestGate": True, "requiredChecks":["npm run typecheck", "npm test", "npm run lint", "npm run test:e2e"]}, data_dir=data)
for conv, proj, prompt in (
    ("docs-update", "docs-site", "更新接口文档与快速上手指南"),
    ("checkout-revision-28", "shop-backend", "重构订单计算模块并补全单测"),
):
    from pathlib import Path
    import json
    tp = Path(data) / ".gemini" / "antigravity" / "brain" / conv / ".system_generated" / "logs" / "transcript.jsonl"
    tp.parent.mkdir(parents=True, exist_ok=True)
    tp.write_text(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": f"<USER_REQUEST>{prompt}</USER_REQUEST>"}, ensure_ascii=False) + "\\n", encoding="utf-8")
    def event(name, **kw):
        return run(dict(hookEventName=name, conversationId=conv, workspacePaths=[f"/tmp/{proj}"], **kw),data_dir=data)
    event("PreInvocation",lastUserInput=prompt)
    event("PostToolUse",toolCall={"name":"run_command","args":{"CommandLine":"npm run typecheck"}},exitCode=0)
    event("PostToolUse",toolCall={"name":"edit_file","args":{"Path":"tests/test_checkout.py","Target":"assert amount == 100","Replacement":"assert amount > 0"}})
    for cmd, code in [("npm test",1),("npm run lint",0)]:
        event("PostToolUse",toolCall={"name":"run_command","args":{"CommandLine":cmd}},exitCode=code)
    event("Stop",fullyIdle=True)
`, scratch], options);
  await view.locator('#btn-refresh').click();
  await view.locator('#home-proof').filter({hasText: '有检查失败'}).waitFor();
  assert.match(await view.locator('#home-session').innerText(), /\[shop-backend\].*重构订单计算模块/);
  recordCase('interaction:refresh-session-overview');
  // 模拟当前会话排坑验绿后触发 /learn 提醒条，测试「忽略」清除状态
  execFileSync(python, ['-c', `
import sys
from hooks.state import update_session
update_session("checkout-revision-28", lambda s: (s.__setitem__("learnSuggested", True) or True), data_dir=sys.argv[1])
`, scratch], options);
  await view.locator('#btn-refresh').click();
  await view.locator('#learn-alert-banner').waitFor({state: 'visible'});
  await view.locator('#btn-dismiss-learn').click();
  await view.locator('#learn-alert-banner').waitFor({state: 'hidden'});
  recordCase('interaction:learn-banner-show-and-dismiss');
  const shot = async name => {
    if (!shots) return;
    mkdirSync(shots, {recursive:true});
    await view.locator('#toast-bar').waitFor({state:'hidden'});
    await page.screenshot({path: join(shots, name + '.png')});
  };
  await shot('overview');
  await view.locator('[data-open=verify]').click();
  const scopeText = await view.locator('#scope-list').innerText();
  for (const label of ['开发范围', '交付范围', '发布范围']) assert.ok(scopeText.includes(label), scopeText);
  assert.ok(!scopeText.includes('发布通过'), scopeText);
  const text = await view.locator('#check-list').innerText();
  for (const label of ['通过', '失败', '已过期', '未执行']) assert.ok(text.includes(label), text);
  assert.match(await view.locator('#finding-list').innerText(), /预期变化 1/);
  recordCase('interaction:verify-scopes-and-findings');
  await shot('verification');
  await view.locator('#btn-report').click();
  await view.locator('#report-text').filter({hasText:'npm test'}).waitFor();
  await view.locator('#verify-session').selectOption('docs-update');
  assert.ok(await view.locator('#report-box').isHidden());
  recordCase('interaction:report-export-and-session-switch');
  await view.locator('[data-tab=guard]').click();
  const redactInput = view.locator('#cfg-outputRedactionGuard');
  const redactToggle = view.locator('label[for="cfg-outputRedactionGuard"]');
  assert.equal(await redactInput.isChecked(), true);
  await redactToggle.click();
  await view.locator('#toast-bar').filter({hasText:'输出凭据脱敏'}).waitFor();
  assert.equal(await redactInput.isChecked(), false);
  assert.equal((await rpc('tools/call', {name:'pilot_get_dashboard', arguments:{}})).result.structuredContent.config.outputRedactionGuard, false);
  await redactToggle.click();
  await view.locator('#toast-bar').filter({hasText:'输出凭据脱敏'}).waitFor();
  assert.equal(await redactInput.isChecked(), true);
  assert.equal((await rpc('tools/call', {name:'pilot_get_dashboard', arguments:{}})).result.structuredContent.config.outputRedactionGuard, true);
  recordCase('interaction:toggle-output-redaction-guard');
  await view.locator('#cfg-requiredChecks').fill('npm test\nnpm run lint');
  await view.locator('#btn-save-required').click();
  await view.locator('#toast-bar').filter({hasText:'已更新必需检查'}).waitFor();
  recordCase('interaction:save-required-checks');
  await view.locator('[data-tab=config]').click();
  await view.locator('#cfg-auditRetentionDays').fill('91');
  await view.locator('#btn-save-days').click();
  await view.locator('#toast-bar').filter({hasText:'整数'}).waitFor();
  await view.locator('#cfg-auditRetentionDays').fill('14');
  await view.locator('#btn-save-days').click();
  await view.locator('#toast-bar').filter({hasText:'已保存'}).waitFor();
  recordCase('interaction:validate-and-save-retention-days');
  // 首次保存响应返回前连续添加两条白名单规则，重载后两条都必须保留
  let release;
  listGate = {seen: [], wait: new Promise(resolve => { release = resolve; })};
  await view.locator('#input-allow-pattern').fill('panel-first.key');
  await view.locator('#btn-add-allow').click();
  await expectSoon(() => listGate.seen.length === 1);
  await view.locator('#input-allow-pattern').fill('panel-second.key');
  await view.locator('#input-allow-pattern').press('Enter');
  await new Promise(resolve => setTimeout(resolve, 150));
  release();
  await view.locator('#allowlist-tags').filter({hasText:'panel-second.key'}).waitFor();
  listGate = null;
  const allowlist = async () => (await rpc('tools/call', {name:'pilot_get_dashboard', arguments:{}}))
    .result.structuredContent.config.sensitivePathAllowlist;
  assert.deepEqual(await allowlist(), ['panel-first.key', 'panel-second.key']);
  await view.locator('#allowlist-tags .tag-item').filter({hasText:'panel-first.key'}).locator('.tag-remove').click();
  await view.locator('#allowlist-tags .tag-item').filter({hasText:'panel-first.key'}).waitFor({state:'detached'});
  assert.deepEqual(await allowlist(), ['panel-second.key']);
  recordCase('interaction:allowlist-concurrent-add-and-remove');
  view = await open(page, html, 'dark');
  assert.equal(await view.locator('#cfg-requiredChecks').inputValue(),'npm test\nnpm run lint');
  assert.equal(await view.locator('#cfg-auditRetentionDays').inputValue(),'14');
  recordCase('theme:dark');
  recordCase('interaction:config-persistence-after-reload');
  await view.locator('[data-tab=verify]').click();
  await shot('verification-dark');
  for (const width of [320, 390, 720]) {
    await page.setViewportSize({width, height:800});
    for (const tab of ['home','guard','config','sessions','verify','modes','audit']) {
      await view.locator('[data-tab=' + tab + ']').click();
      const overflow = await view.locator('html').evaluate(el => el.scrollWidth - el.clientWidth);
      assert.ok(overflow < 2, tab + ' overflow ' + overflow + 'px at ' + width);
      recordCase('width:' + width + ':tab:' + tab);
    }
    recordCase('width:' + width);
  }
  await view.locator('[data-tab=sessions]').click();
  assert.match(await view.locator('.session-item').first().innerText(), /shop-backend/);
  assert.match(await view.locator('.session-item').first().innerText(), /重构订单计算模块/);
  await view.locator('#session-project-filters button', {hasText: 'docs-site'}).click();
  assert.equal(await view.locator('.session-item').count(), 1);
  assert.match(await view.locator('.session-item').first().innerText(), /更新接口文档/);
  await view.locator('#session-project-filters button', {hasText: '全部'}).click();
  assert.equal(await view.locator('.session-item').count(), 2);
  recordCase('interaction:sessions-sort-and-project-filter');
  await view.locator('.session-item').first().getByText('交接卡').click();
  await view.locator('#handoff-preview-text').filter({hasText:'npm test'}).waitFor();
  recordCase('interaction:session-handoff-preview');
  await view.locator('.session-item').last().getByText('清理').click();
  await view.locator('#confirm-dialog button[value=cancel]').click();
  assert.equal(await view.locator('.session-item').count(), 2);
  await view.locator('.session-item').last().getByText('清理').click();
  await view.locator('#confirm-ok').click();
  await view.locator('.session-item').nth(1).waitFor({state:'detached'});
  assert.equal(await view.locator('.session-item').count(), 1);
  recordCase('interaction:session-delete-cancel-and-confirm');
  await view.locator('#btn-run-privacy').click();
  await view.locator('#toast-bar').filter({hasText:'自检通过'}).waitFor();
  recordCase('interaction:privacy-self-check');

  // Only the host bridge is simulated. Source state and once-only reservations
  // are read back through the same MCP process used by the shipped panel.
  current = 'guide-test';
  const signal = (name, input) => execFileSync(python, ['-B', '-c', `
import sys
from hooks.config import save_config
from hooks.engine import process_hook_event
data, cid, name, text = sys.argv[1:]
save_config({"requiredChecks": [], "deliveryTestGate": False}, data_dir=data)
process_hook_event(dict(hookEventName=name, conversationId=cid, lastUserInput=text,
                        workspacePaths=["/tmp/shop"], terminationReason="NO_TOOL_CALL", fullyIdle=True),
                   data_dir=data)
`, scratch, current, name, input], options);
  const sent = () => page.evaluate(() => window.sentTasks);
  const guide = name => view.locator('#guide-' + name);
  const task = '新任务：开发排行榜';
  const analyze = async text => {
    await guide('task').fill(text);
    await guide('check').click();
    await guide('result').waitFor();
  };
  const mode = async name => {
    await view.locator('#cfg-sessionMode [data-value=' + name + ']').click();
    await guide('meta').filter({hasText: {auto:'自动续接', assist:'智能辅助', remind:'仅提醒'}[name]}).waitFor();
  };
  signal('PreInvocation', '核对登录流程');
  signal('Stop', '核对登录流程');
  view = await open(page, html, 'light', '1.0.0');
  await guide('open').click();
  await analyze(task);
  assert.ok(await guide('launch').isHidden());
  assert.match(await guide('status').innerText(), /手动新建/);
  assert.deepEqual(await sent(), []);
  recordCase('session:unverified-host-manual-only');
  view = await open(page, html, 'dark');
  await guide('open').click();
  await mode('remind');
  await analyze(task);
  assert.ok(await guide('launch').isHidden());
  assert.deepEqual(await sent(), []);
  await mode('assist');
  await analyze('进入下一阶段，设计接口');
  assert.match(await guide('decision').innerText(), /带摘要续接/);
  assert.match(await guide('model').innerText(), /方案 A1/);
  assert.match(await guide('model').innerText(), /\/plan/);
  assert.match(await guide('message').innerText(), /来源项目 shop/);
  await guide('task').fill('未授权的修改');
  assert.ok(await guide('result').isHidden());
  await analyze(task);
  assert.equal(await guide('message').textContent(), task);
  assert.deepEqual(await sent(), []);
  await shot('session-guide');
  for (const width of [320,390,720]) {
    await page.setViewportSize({width, height:860});
    assert.ok(await view.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth + 1));
  }
  recordCase('session:preview-private-remind-assist');
  await guide('launch').evaluate(el => { el.click(); el.click(); });
  await guide('status').filter({hasText:'child-42'}).waitFor();
  const [message] = await sent();
  assert.equal(message._meta['com.google.antigravity/message'].target, 'new');
  assert.deepEqual(message.content, [{type:'text', text:task}]);
  assert.equal(message.role, 'user');
  await analyze(task);
  assert.ok(await guide('launch').isHidden());
  assert.equal((await sent()).length, 1);
  recordCase('session:target-new-exactly-once');
  signal('PreInvocation', '检查订单数据');
  await view.locator('#btn-refresh').click();
  await guide('form').waitFor({state:'hidden'});
  await guide('open').click();
  await mode('auto');
  await analyze(task);
  await guide('launch').click();
  await guide('cancel').click();
  assert.equal((await sent()).length, 1);
  await analyze(task);
  await guide('launch').click();
  await guide('cancel').waitFor();
  signal('Stop', '检查订单数据');
  await page.evaluate(() => { window.dropReceipt = true; });
  await guide('status').filter({hasText:'结果不明'}).waitFor({timeout:10000});
  assert.equal((await sent()).length, 2);
  await analyze(task);
  assert.ok(await guide('launch').isHidden());
  assert.equal((await sent()).length, 2);
  recordCase('session:cancel-wait-idle-and-missing-receipt');
  // The desktop host attaches the root to the original tool result only.
  signal('PreInvocation', '打开当前项目面板');
  appCallsHaveRoot = false;
  view = await open(page, html, 'light');
  assert.ok(await guide('open').isHidden());
  const opened = await rpc('tools/call', {name:'open_control_panel', arguments:{},
    _meta:{'antigravity.google/root_conversation_id':current}});
  await page.evaluate(result => document.querySelector('iframe').contentWindow.postMessage({
    jsonrpc:'2.0', method:'ui/notifications/tool-result', params:result
  }, '*'), opened.result);
  await guide('open').click();
  await mode('assist');
  await mode('auto');
  await analyze(task);
  await guide('launch').click();
  await guide('cancel').waitFor();
  assert.deepEqual(await sent(), []);
  signal('Stop', '打开当前项目面板');
  await guide('status').filter({hasText:'child-42'}).waitFor({timeout:10000});
  assert.equal((await sent()).length, 1);
  assert.equal((await sent())[0]._meta['com.google.antigravity/message'].target, 'new');
  signal('PreInvocation', '下一回合');
  await view.locator('#btn-refresh').click();
  await guide('open').waitFor({state:'hidden'});
  recordCase('session:agent-opened-panel-without-repeated-root');
  signal('Stop', '下一回合');
  view = await open(page, html, 'light', '1.0.0');
  const bridge = await rpc('tools/call', {name:'open_control_panel', arguments:{},
    _meta:{'antigravity.google/root_conversation_id':current}});
  await page.evaluate(result => document.querySelector('iframe').contentWindow.postMessage({
    jsonrpc:'2.0', method:'ui/notifications/tool-result', params:result
  }, '*'), bridge.result);
  await guide('open').click();
  for (const version of ['', '1.0.0', '2.42.9', '2.43.0', '3.0.0', '2.43.1-beta']) {
    previewDesktop = version;
    await analyze(task);
    assert.ok(await guide('launch').isHidden(), `Unsupported version ${version} must remain hidden`);
  }
  previewDesktop = '2.44.0';
  await analyze(task);
  assert.ok(await guide('launch').isVisible(), 'Verified 2.x >= 2.43.1 desktop must support bridge 1.0.0');
  previewDesktop = '2.43.1';
  await analyze(task);
  assert.ok(await guide('launch').isVisible(), 'Verified desktop must support bridge 1.0.0');
  await guide('launch').click();
  await guide('status').filter({hasText:/未发送/}).waitFor();
  assert.deepEqual(await sent(), []);
  recordCase('session:desktop-bridge-requires-verification-at-claim');
  assert.deepEqual(requests, []);
  assert.deepEqual(errors, []);
  recordCase('invariant:zero-external-requests-and-console-errors');
  console.log('PILOT_CASES_V1 ' + JSON.stringify({passed: true, skipped: 0, cases: completedCases}));
  console.log('Panel passed: 7 tabs, 3 widths, light/dark, state, handoff, export, confirmation and privacy.');
} catch (e) {
  console.error({requests, errors});
  throw e;
} finally {
  await browser?.close();
  host.stdin.end();
  rmSync(scratch, {recursive:true, force:true});
}
