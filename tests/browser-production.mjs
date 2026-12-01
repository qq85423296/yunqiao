import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const go = process.env.GO_BIN || '/tmp/yunqiao-go1.27.4/go/bin/go';
const frpDir = '/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yunqiao-production-ui-'));
const evidence = path.resolve('.impeccable/review/production');
fs.mkdirSync(evidence, { recursive: true });
const results = [];
const processes = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const adminToken = 'local-ui-admin-token-not-for-production';
const dbSecret = 'local-ui-db-secret-not-for-production-000000';
const managerPort = 37300;
const connectorPort = 37301;
const managerURL = `http://127.0.0.1:${managerPort}`;
let wsUrl;

function start(command, args, env = {}) {
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ['ignore', 'ignore', 'pipe'] });
  processes.push(child);
  child.stderr.on('data', () => {});
  return child;
}
async function getJSON(url, options = {}) {
  const response = await fetch(url, options);
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch { throw new Error(`Invalid JSON ${url}: ${text.slice(0, 200)}`); }
  if (!response.ok) throw new Error(`${url} ${response.status}: ${JSON.stringify(data)}`);
  return data;
}
async function postJSON(url, body, admin = false) {
  return getJSON(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(admin ? { Authorization: `Bearer ${adminToken}` } : {}) }, body: JSON.stringify(body) });
}
async function waitURL(url, timeout = 12000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try { await getJSON(url); return; } catch { await sleep(150); }
  }
  throw new Error(`Service not ready ${url}`);
}
async function portFree(port) {
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(false));
    probe.listen(port, '127.0.0.1', () => probe.close(() => resolve(true)));
  });
}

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
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`CDP timeout: ${method}`)), 30000);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }
}
let cdp;
let sessionId;
async function evaluate(expression) {
  const response = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId);
  if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description || response.exceptionDetails.text);
  return response.result?.value;
}
async function viewport(width, height = 900) {
  await cdp.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 }, sessionId);
  await sleep(120);
}
async function goto(url) {
  await cdp.send('Page.navigate', { url }, sessionId);
  await sleep(350);
}
async function click(selector) {
  const found = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
  if (!found) throw new Error(`Missing click target ${selector}: ${await evaluate('document.body.innerText')}`);
  await sleep(90);
}
async function setValue(selector, value) {
  const changed = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  if (!changed) throw new Error(`Missing input ${selector}`);
  await sleep(60);
}
async function waitFor(expression, timeout = 7000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (await evaluate(expression)) return true;
    await sleep(100);
  }
  throw new Error(`Wait failed ${expression}\n${await evaluate('document.body.innerText')}`);
}
async function check(name, expression) {
  const value = await evaluate(expression);
  results.push({ name, pass: !!value, value: !!value });
}
async function shot(name) {
  await evaluate(`document.querySelector('#toast-region')?.replaceChildren(); document.activeElement?.blur(); window.scrollTo(0, 0); true`);
  const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }, sessionId);
  fs.writeFileSync(path.join(evidence, name), Buffer.from(data, 'base64'));
}

let fatalError = null;
try {
  if (!(await portFree(managerPort)) || !(await portFree(connectorPort)) || !(await portFree(37310))) throw new Error('production UI test port is occupied');
  const managerBinary = path.join(tmp, 'yunqiao-manager');
  const connectorBinary = path.join(tmp, 'yunqiao-connector');
  for (const [output, pkg] of [[managerBinary, './cmd/yunqiao-manager'], [connectorBinary, './cmd/yunqiao-connector']]) {
    const build = spawn(go, ['build', '-o', output, pkg], { cwd: root, env: process.env, stdio: 'inherit' });
    await new Promise((resolve, reject) => { build.on('exit', code => code === 0 ? resolve() : reject(new Error(`go build ${pkg} failed ${code}`))); });
  }
  start(managerBinary, ['-addr', `127.0.0.1:${managerPort}`, '-public-url', managerURL,
    '-relay-addr', '127.0.0.1', '-db-path', path.join(tmp, 'manager.db'), '-work-dir', path.join(tmp, 'manager-work'),
    '-plugin-addr', '127.0.0.1:37310', '-bind-port-start', '37320', '-vhost-http-port-start', '37330',
    '-admin-port-start', '37340', '-frpc-admin-port-start', '37350', '-remote-port-start', '37360',
    '-remote-port-range-size', '5', '-max-instances', '3', '-frps-binary', `${frpDir}/frps`, '-skip-engine-start'], {
    YUNQIAO_ADMIN_TOKEN: adminToken, YUNQIAO_DB_SECRET: dbSecret,
  });
  await waitURL(`${managerURL}/api/health`);
  const enrollment = await postJSON(`${managerURL}/api/v1/enrollments`, {}, true);
  start(connectorBinary, ['-addr', `127.0.0.1:${connectorPort}`, '-data-dir', path.join(tmp, 'connector-data'),
    '-manager-url', managerURL, '-enrollment-id', enrollment.enrollment_id, '-name', '正式 UI 测试 NAS',
    '-platform', 'linux', '-arch', 'amd64', '-frpc-binary', `${frpDir}/frpc`], {
    YUNQIAO_ENROLLMENT_SECRET: enrollment.secret,
  });
  await waitURL(`http://127.0.0.1:${connectorPort}/api/health`);
  const status = await getJSON(`http://127.0.0.1:${connectorPort}/api/status`);
  if (!status.bound) throw new Error('connector did not bind');

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'yunqiao-production-chrome-'));
  const chrome = start(process.env.CHROME_PATH || path.join(root, 'prototype/chrome-no-sandbox.sh'), [
    '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--mute-audio', '--disable-gpu',
    '--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--window-size=1440,900', 'about:blank',
  ]);
  chrome.stderr.on('data', chunk => {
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

  await viewport(1440, 900);
  await goto(managerURL);
  await waitFor(`document.querySelector('#setup-password')`);
  await setValue('#setup-password', 'production-password-2026');
  await setValue('#setup-password-confirm', 'production-password-2026');
  await setValue('#setup-public-url', managerURL);
  await click('#login-submit');
  await waitFor(`!document.querySelector('#app-shell').hidden`);
  await check('真实首页安装设置密码并自动登录', `!document.querySelector('#app-shell').hidden && !document.querySelector('#setup-password')`);
  await click('[data-action="logout"]');
  await waitFor(`document.querySelector('#admin-password')`);
  await setValue('#admin-password', 'wrong-password');
  await click('#login-submit');
  await waitFor(`document.querySelector('#login-error')?.innerText.includes('unauthorized')`);
  await setValue('#admin-password', 'production-password-2026');
  await click('#login-submit');
  await waitFor(`!document.querySelector('#app-shell').hidden`);
  await check('真实密码错误拒绝且正确密码登录', `!document.querySelector('#app-shell').hidden`);
  await check('真实管理中心默认深色石墨主题', `document.documentElement.dataset.theme === 'dark'`);
  await click('[data-route="devices"]');
  await waitFor(`document.querySelector('.device-table')`);
  await check('真实 management_state 在线显示管理在线', `document.querySelector('#main-content').innerText.includes('管理在线')`);
  await check('管理中心设备在通道之前且无独立诊断菜单', `document.querySelectorAll('.nav-item').length === 4 && document.querySelectorAll('.nav-item')[1].dataset.route === 'devices' && !document.querySelector('[data-route="diagnostics"]')`);
  await click('[data-route="settings"]');
  await check('设置页仅显示真实操作按钮', `document.querySelector('[data-action="refresh-health"]') && document.querySelector('[data-action="toggle-theme"]') && document.querySelector('[data-action="logout"]') && !document.body.innerText.includes('界面偏好')`);

  await click('[data-route="devices"]');
  await click('[data-action="add-device"]');
  await click('[data-action="generate-enrollment"]');
  await waitFor(`document.querySelector('#material-secret')`);
  await check('设备页生成真实接入材料', `document.querySelector('#material-enrollment_id').value.startsWith('enr_') && document.querySelector('#material-secret').value.length === 64`);
  await click('#dialog-content [data-action="close-dialog"]');
  await check('绑定秘密已清除', `!document.body.innerText.includes('${enrollment.secret}')`);

  await click('[data-route="tunnels"]');
  await click('[data-action="new-tunnel"]');
  await check('真实新建通道在弹窗中打开', `document.querySelector('#task-dialog').open && document.querySelector('#task-dialog #tunnel-form')`);
  await setValue('#tunnel-name', '正式后端服务');
  await setValue('#local-port', '8080');
  await setValue('#custom-domain', 'production.test');
  await click('#create-tunnel-submit');
  await waitFor(`!document.querySelector('#task-dialog').open && document.querySelector('#main-content').innerText.includes('production.test')`);
  await check('真实创建成功提示在页面层显示', `document.querySelector('#toast-region').innerText.includes('访问通道已创建')`);
  await sleep(400);
  await check('真实 HTTP 通道已创建', `document.body.innerText.includes('production.test')`);
  const tunnels = await getJSON(`${managerURL}/api/v1/tunnels`, { headers: { Authorization: `Bearer ${adminToken}` } });
  if (tunnels.tunnels.length !== 1 || tunnels.tunnels[0].custom_domain !== 'production.test') throw new Error('tunnel was not persisted');
  await check('通道入口包含实例 HTTP 端口', `document.body.innerText.includes('production.test:37330')`);
  await check('无外部探测保持未验证', `document.body.innerText.includes('未外部验证') || document.body.innerText.includes('未验证')`);
  const channelID = tunnels.tunnels[0].channel_id;
  const verification = await postJSON(`${managerURL}/api/v1/tunnels/${channelID}/verify`, {}, true);
  results.push({ name: '真实外部验证返回 VPS HTTP 证据', pass: verification.source === 'manager_external_http' && verification.url.includes('production.test:37330') && verification.reachable === false && verification.error.length > 0, value: { source: verification.source, reachable: verification.reachable, error: verification.error } });
  const monitor = await getJSON(`${managerURL}/api/v1/monitor`, { headers: { Authorization: `Bearer ${adminToken}` } });
  if (!Array.isArray(monitor.channels) || monitor.channels.length !== 1 || !monitor.generated_at) throw new Error('monitor did not return real channel statistics');
  await click('[data-route="dashboard"]');
  await waitFor(`document.querySelector('.monitor-stats') && document.querySelector('.verification-list')`);
  await click('[data-action="refresh-monitor"]');
  await waitFor(`document.querySelector('.traffic-list .traffic-row')`, 15000);
  await check('首页显示今日输入输出统计', `document.querySelector('.monitor-stats').innerText.includes('今日输入') && document.querySelector('.monitor-stats').innerText.includes('今日输出') && !!document.querySelector('.traffic-list')`);
  await check('首页显示真实流量和验证区域', `document.querySelector('.traffic-list') && document.querySelector('.verification-list')`);
  await click('[data-action="verify-tunnel"]');
  await waitFor(`document.querySelector('#toast-region').innerText.includes('外部验证未通过')`);
  await check('首页验证失败显示真实原因', `document.querySelector('.verification-list').innerText.includes('外部不可达') && document.querySelector('.verification-error')?.innerText.length > 0`);
  await shot('manager-production-monitor.png');

  await click('[data-route="tunnels"]');
  await click('[data-action="go-diagnostics"]');
  await check('真实状态监测弹窗已打开', `document.querySelector('#task-dialog').open && document.querySelector('#dialog-content').innerText.includes('状态监测')`);
  await click('[data-action="run-diagnostic"]');
  await waitFor(`document.querySelectorAll('.stage').length === 5`);
  await waitFor(`document.querySelector('.stage:first-child .stage-evidence')?.innerText.includes('local_service_tcp')`, 20000);
  await check('真实诊断展示嵌套证据与采集来源', `document.querySelector('.stage:first-child').innerText.includes('local_service_tcp') && !document.querySelector('.stage:first-child').innerText.includes('未提供证据')`);
  await check('真实诊断弹窗包含五段结果且不伪造外部验证', `document.querySelector('#dialog-content').innerText.includes('本地服务') && document.querySelector('#dialog-content').innerText.includes('公网入口') && document.querySelector('.stage:last-child').innerText.includes('未验证')`);
  await shot('manager-production-diagnostics.png');

  await click('[data-route="devices"]');
  await click('[data-action="revoke-device"]');
  await check('撤销需要显式确认', `document.querySelector('#revoke-confirm') !== null`);
  await click('#revoke-confirm');
  await click('#confirm-revoke');
  await sleep(500);
  const devices = await getJSON(`${managerURL}/api/v1/devices`, { headers: { Authorization: `Bearer ${adminToken}` } });
  if (devices.devices[0].status !== 'revoked' || !devices.devices[0].start_disabled) throw new Error('device was not revoked');

  await viewport(390, 844);
  await click('[data-route="dashboard"]');
  await check('390 管理中心无横向溢出', `document.documentElement.scrollWidth <= innerWidth`);
  await shot('manager-production-390.png');

  await goto(`http://127.0.0.1:${connectorPort}`);
  await waitFor(`document.body.innerText.includes('${status.managerUrl}')`);
  await check('连接端显示真实管理中心地址', `document.body.innerText.includes('${status.managerUrl}')`);
  await check('连接端无通道编辑入口但允许本地解绑', `!document.querySelector('[data-action="new-tunnel"],[data-action="delete-tunnel"]') && document.querySelector('[data-action="unbind"]')`);
  await check('连接端不伪造公网已验证状态', `!document.body.innerText.includes('外部已验证')`);
  await click('#help-open');
  await check('真实连接端帮助弹窗可用', `document.querySelector('#rebind-dialog').open && document.querySelector('#deploy-command').innerText.includes('gitee.com/zhpjuyun/yunqiao/raw/main/scripts/install-manager.sh')`);
  await click('#rebind-dialog [data-action="close-rebind"]');
  await shot('connector-production-390.png');
  await evaluate(`window.confirm = () => true`);
  await click('[data-action="unbind"]');
  await waitFor(`document.querySelector('#pair-form')`);
  const credentialsRemoved = !fs.existsSync(path.join(tmp, 'connector-data', 'credentials.json'));
  const backupRoot = path.join(tmp, 'connector-data', 'rebind-backups');
  const backups = fs.existsSync(backupRoot) ? fs.readdirSync(backupRoot) : [];
  await check('真实本地解绑停止当前身份并保留备份', `document.querySelector('#pair-form')`);
  results[results.length - 1].pass = results[results.length - 1].pass && credentialsRemoved && backups.length > 0;
  results[results.length - 1].value = { credentialsRemoved, backupCount: backups.length };
  if (cdp.exceptions.length) throw new Error(`browser exceptions: ${cdp.exceptions.join(';')}`);
} catch (error) {
  fatalError = error;
  console.error('PRODUCTION_UI_FATAL', error.message);
} finally {
  for (const child of processes.reverse()) {
    try { child.kill('SIGTERM'); } catch {}
  }
  await sleep(300);
  const failed = results.filter(item => !item.pass);
  const report = { ok: !fatalError && failed.length === 0, fatalError: fatalError?.message || null, results, evidence, scope: 'real Go manager/connector with real enrollment and SQLite; no real frp in this UI test' };
  fs.writeFileSync(path.resolve('data/production-ui-results.json'), JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {}
  if (fatalError || failed.length) process.exitCode = 1;
}
