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
const current = 'checkout-revision-28';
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

async function open(page, html, theme) {
  await page.setContent('<style>body{margin:0}iframe{width:100%;height:100%;border:0;display:block}</style><iframe title="Pilot"></iframe>');
  await page.evaluate(({html, theme}) => {
    const frame = document.querySelector('iframe');
    window.onmessage = async ({source, data}) => {
      if (source !== frame.contentWindow || data.id === undefined) return;
      const base = {jsonrpc: '2.0', id: data.id};
      if (data.method === 'ui/initialize') {
        source.postMessage({...base, result: {protocolVersion: data.params.protocolVersion,
          hostInfo:{name:'pilot-test', version:'1.0'}, hostCapabilities:{serverTools:{}},
          hostContext:{theme, displayMode:'inline'}}}, '*');
      } else if (data.method === 'tools/call') {
        const response = await window.pilotTestRpc(data.params);
        source.postMessage({...response, id: data.id}, '*');
      } else source.postMessage({...base, result:{}}, '*');
    };
    frame.srcdoc = html;
  }, {html, theme});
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
