import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const evidence = path.resolve('.impeccable/review/prototype-finesse');
fs.mkdirSync(evidence, { recursive: true });
const results = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let wsUrl;
let cdp;
let sessionId;

class Cdp {
  constructor() { this.id = 0; this.pending = new Map(); this.exceptions = []; }
  async connect() {
    this.ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => { this.ws.onopen = resolve; this.ws.onerror = reject; });
    this.ws.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.method === 'Runtime.exceptionThrown') this.exceptions.push(message.params.exceptionDetails?.exception?.description || message.params.exceptionDetails?.text || 'unknown');
      if (!message.id || !this.pending.has(message.id)) return;
      const { resolve, reject, timer } = this.pending.get(message.id);
      clearTimeout(timer); this.pending.delete(message.id);
      if (message.error) reject(new Error(message.error.message)); else resolve(message.result);
    };
  }
  send(method, params = {}, session) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`CDP timeout: ${method}`)), 30000);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params, ...(session ? { sessionId: session } : {}) }));
    });
  }
}
async function evaluate(expression) {
  const response = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId);
  if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description || response.exceptionDetails.text);
  return response.result?.value;
}
async function viewport(width, height = 900) {
  await cdp.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 }, sessionId);
  await sleep(100);
}
async function goto(url) { await cdp.send('Page.navigate', { url }, sessionId); await sleep(350); }
async function click(selector) {
  const found = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
  if (!found) throw new Error(`Missing click target ${selector}: ${await evaluate('document.body.innerText')}`);
  await sleep(90);
}
async function setValue(selector, value) {
  const changed = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  if (!changed) throw new Error(`Missing input ${selector}`);
  await sleep(50);
}
async function waitFor(expression, timeout = 7000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (await evaluate(expression)) return true;
    await sleep(80);
  }
  throw new Error(`Wait failed ${expression}\n${await evaluate('document.body.innerText')}`);
}
async function check(name, expression) { results.push({ name, pass: !!(await evaluate(expression)) }); }
async function shot(name) {
  await evaluate(`document.activeElement?.blur(); window.scrollTo(0, 0); document.querySelectorAll('.toast-region').forEach((region) => region.replaceChildren()); true`);
  const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }, sessionId);
  fs.writeFileSync(path.join(evidence, name), Buffer.from(data, 'base64'));
}

const chrome = spawn(path.join(root, 'prototype/chrome-no-sandbox.sh'), [
  '--headless=new', '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check',
  '--mute-audio', '--disable-gpu', '--use-angle=swiftshader', '--enable-unsafe-swiftshader',
  `--user-data-dir=${fs.mkdtempSync(path.join(os.tmpdir(), 'yq-prototype-chrome-'))}`, '--window-size=1440,900', 'about:blank',
]);
chrome.stderr.on('data', (chunk) => {
  const match = String(chunk).match(/DevTools listening on (ws:\/\/\S+)/);
  if (match) wsUrl = match[1];
});
const started = Date.now();
while (!wsUrl && Date.now() - started < 30000) await sleep(100);
if (!wsUrl) throw new Error('Chromium DevTools unavailable');
cdp = new Cdp();
await cdp.connect();
const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank', newWindow: true });
({ sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true }));
await cdp.send('Page.enable', {}, sessionId);
await cdp.send('Runtime.enable', {}, sessionId);

try {
  await viewport(1440, 900);
  await goto('http://127.0.0.1:37004/');
  await waitFor(`document.querySelector('.health-strip')`);
  await check('概览展示管理中心、设备和通道', `document.body.innerText.includes('管理中心运行中') && document.body.innerText.includes('feiniu') && document.body.innerText.includes('需要处理')`);
  await check('桌面无横向溢出', `document.documentElement.scrollWidth <= innerWidth`);
  await shot('dashboard-desktop.png');
  await click('.issue [data-action="channel-status"]');
  await waitFor(`document.querySelector('#task-dialog').open`);
  await check('异常通道诊断第一段失败且后续未执行', `document.querySelector('#task-dialog .stage.failed') && document.querySelector('#task-dialog').innerText.includes('本地服务未响应') && document.querySelector('#task-dialog').innerText.includes('未执行')`);
  await click('#task-dialog [data-action="close-dialog"]');

  await click('[data-route="devices"]');
  await waitFor(`document.querySelector('.device-table')`);
  await check('设备配置版本列宽正常', `document.querySelector('.device-table th:nth-child(4)').getBoundingClientRect().width >= 100`);
  await click('[data-action="device-status"]');
  await waitFor(`document.querySelector('#task-dialog').open`);
  await check('设备状态弹窗展示实例与版本', `document.querySelector('#dialog-content').innerText.includes('relay_zhp') && document.querySelector('#dialog-content').innerText.includes('要求 4 / 实际 4')`);
  await click('#task-dialog [data-action="close-dialog"]');

  await click('[data-route="tunnels"]');
  await click('[data-action="new-tunnel"]');
  await waitFor(`document.querySelector('#tunnel-form')`);
  await check('新建表单使用左右分区', `document.querySelector('.form-split .public') && document.querySelector('.form-split .local')`);
  await shot('create-tunnel-desktop.png');
  await setValue('#tunnel-name', '照片备份');
  await setValue('#local-port', '18081');
  await setValue('#tunnel-domain', '203.0.113.10:37004');
  await click('#tunnel-form button[type="submit"]');
  await waitFor(`!document.querySelector('#task-dialog').open && document.body.innerText.includes('照片备份')`);
  await check('创建成功后提示在页面层可见', `document.querySelector('#toast-region').innerText.includes('通道已创建')`);
  await check('创建通道后列表出现新记录', `document.body.innerText.includes('照片备份') && document.body.innerText.includes('18081')`);

  const newId = await evaluate(`document.querySelector('[data-tunnel-id^="ch_"]:last-of-type')?.dataset.tunnelId || ''`);
  await evaluate(`document.querySelector('[data-action="channel-status"][data-id="${newId}"]').focus()`);
  await click(`[data-action="channel-status"][data-id="${newId}"]`);
  await waitFor(`document.querySelector('#task-dialog').open`);
  await click('[data-action="toggle-stage"][data-stage="5"]');
  await check('第五段显示未验证而非伪造通过', `document.querySelector('#dialog-content').innerText.includes('尚未提供独立外部探测证据')`);
  await click('[data-action="rerun-diagnostic"]');
  await waitFor(`document.querySelector('#task-dialog').innerText.includes('检测完成')`);
  await click('#task-dialog [data-action="close-dialog"]');
  await check('重检后关闭仍返回原触发按钮', `document.activeElement?.dataset.action === 'channel-status' && document.activeElement?.dataset.id === '${newId}'`);

  await click(`[data-action="edit-tunnel"][data-id="${newId}"]`);
  await setValue('#local-port', '18082');
  await click('#tunnel-form button[type="submit"]');
  await waitFor(`document.body.innerText.includes('18082')`);
  await check('编辑通道保存新端口', `document.body.innerText.includes('18082')`);

  await click('[data-route="devices"]');
  await click('[data-action="add-device"]');
  await waitFor(`document.querySelector('#material-secret')`);
  await evaluate(`document.execCommand = (command) => { window.__copied = document.activeElement?.value || ''; return command === 'copy'; }`);
  await click('[data-action="copy-material"]');
  await waitFor(`document.querySelector('#task-dialog .dialog-toast-region .toast')`);
  await check('复制提示几何位置在弹窗内', `(() => { const toast = document.querySelector('#task-dialog .dialog-toast-region .toast'); const dialog = document.querySelector('#task-dialog'); const t = toast.getBoundingClientRect(); const d = dialog.getBoundingClientRect(); return t.left >= d.left && t.right <= d.right && t.top >= d.top && t.bottom <= d.bottom && getComputedStyle(document.querySelector('#task-dialog .dialog-toast-region')).position === 'absolute'; })()`);
  await check('接入材料在弹窗上层提示复制成功', `document.querySelector('#task-dialog .dialog-toast-region').innerText.includes('已复制接入材料') && !document.querySelector('#toast-region')?.innerText.includes('已复制接入材料')`);
  await shot('enrollment-dialog.png');
  await click('#task-dialog [data-action="close-dialog"]');

  await click('[data-route="tunnels"]');
  await click(`[data-action="delete-tunnel"][data-id="${newId}"]`);
  await click('[data-action="confirm-delete"]');
  await waitFor(`!document.body.innerText.includes('照片备份')`);
  await check('删除通道后列表移除', `!document.body.innerText.includes('照片备份')`);

  await click('[data-route="settings"]');
  await click('[data-action="theme"]');
  await check('浅色主题生效', `document.documentElement.dataset.theme === 'light'`);
  await shot('settings-light.png');
  await click('[data-route="dashboard"]');
  await click('[data-action="new-tunnel"]');
  await waitFor(`document.querySelector('#tunnel-form')`);
  await check('主按钮使用近黑高对比文字', `getComputedStyle(document.querySelector('#tunnel-form .button-primary')).color === 'rgb(31, 23, 16)'`);
  const primaryRect = await evaluate(`(() => { const r = document.querySelector('#tunnel-form .button-primary').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: primaryRect.x, y: primaryRect.y }, sessionId);
  await sleep(250);
  await check('浅色主按钮悬停仍保持高对比', `getComputedStyle(document.querySelector('#tunnel-form .button-primary')).color === 'rgb(31, 23, 16)' && getComputedStyle(document.querySelector('#tunnel-form .button-primary')).backgroundColor === 'rgb(196, 134, 23)'`);
  await shot('create-tunnel-light.png');
  await click('#task-dialog [data-action="close-dialog"]');
  await click('[data-action="theme"]');

  await viewport(390, 844);
  await click('[data-route="dashboard"]');
  await check('手机概览无横向溢出', `document.documentElement.scrollWidth <= innerWidth`);
  await check('手机明确标识交互原型示例数据', `document.querySelector('.prototype-label') && getComputedStyle(document.querySelector('.prototype-label')).display !== 'none' && document.querySelector('.prototype-label').innerText.includes('交互原型 · 示例数据')`);
  await shot('dashboard-mobile.png');
  await click('[data-action="new-tunnel"]');
  await waitFor(`document.querySelector('#tunnel-form')`);
  await check('手机表单无横向溢出', `document.documentElement.scrollWidth <= innerWidth`);
  await shot('create-tunnel-mobile.png');
  await click('#task-dialog [data-action="close-dialog"]');
  await click('[data-route="devices"]');
  await click('[data-action="add-device"]');
  await waitFor(`document.querySelector('#material-secret')`);
  await check('手机复制控件均达到 44px', `document.querySelector('.material-actions .button').getBoundingClientRect().height >= 44 && [...document.querySelectorAll('.material-value .button-icon')].every((el) => el.getBoundingClientRect().width >= 44 && el.getBoundingClientRect().height >= 44)`);
  await click('#task-dialog [data-action="close-dialog"]');
  await click('[data-route="dashboard"]');

  for (const width of [320, 375, 414, 768]) {
    await viewport(width, 900);
    await check(`${width}px 宽度无横向溢出`, `document.documentElement.scrollWidth <= innerWidth`);
    if (width === 320) await shot('dashboard-320.png');
  }

  await check('无未捕获 JavaScript 异常', `true`);
  results[results.length - 1].pass = cdp.exceptions.length === 0;
  if (cdp.exceptions.length) results[results.length - 1].value = cdp.exceptions;
} finally {
  console.log(JSON.stringify({ ok: results.every((item) => item.pass), results, evidence }, null, 2));
  await cdp.send('Browser.close').catch(() => {});
  try { chrome.kill('SIGKILL'); } catch {}
}
