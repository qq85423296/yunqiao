import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  cacheDir, cacheTempDir, closeServer, findAvailablePort, sleep,
  spawnTracked, stopProcess, TEST_HOST, waitForPortFree,
} from './browser-process-helper.mjs';

// 仅测试静态资源与 HTTP 契约；此进程不是正式 Go 后端，也不提供真实 frp 证据。
const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const managerRoot = path.join(projectRoot, 'web/manager');
const connectorRoot = path.join(projectRoot, 'web/connector');
const evidenceDir = cacheTempDir(projectRoot, 'browser-ui-evidence');
const results = [];
const requests = [];
const mime = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };
const device = () => ({
  device_id: 'dev_test', name: '测试 NAS', platform: 'linux', arch: 'amd64', management_state: 'online',
  relay_instance: { relay_instance_id: 'relay_test', bind_port: 37100, vhost_http_port: 37200, engine_state: 'not_started', remote_port_range: { start: 37300, end: 37309 } },
  desired_revision: 3, observed_revision: 2, created_at: '2026-11-25T06:00:00Z',
});
const tunnel = () => ({ channel_id: 'ch_test', device_id: 'dev_test', name: '测试 HTTP 服务', type: 'http', local_ip: '127.0.0.1', local_port: 8080, custom_domain: 'app.test', enabled: true, desired_revision: 3, observed_revision: 2 });
const fixture = {
  devices: [device()], tunnels: [tunnel()], audit: [{ action: 'device.view', actor: 'admin-test', message: '读取测试设备', created_at: '2026-11-25T06:00:00Z', status: 'ok' }],
  enrollmentError: false,
  tunnelError: false,
  connectorStatus: { bound: false, version: 'test-connector', frpConnected: false, engineState: 'not_started' },
  pairError: false,
  rebindError: false,
  verified: {},
  setupRequired: true,
};
function appLaunchKind(item) {
  if (item.template_id === 'ssh') return 'command';
  if (item.template_id === 'rdp') return 'file';
  return item.type === 'http' ? 'browser' : 'endpoint';
}
function appRecords() {
  return fixture.tunnels.map((item) => ({
    id: item.app_id || `app_${(item.channel_id || item.tunnel_id).replace(/^ch_/, '')}`,
    device_id: item.device_id, channel_id: item.channel_id || item.tunnel_id, name: item.name,
    template_id: item.template_id || '', template_version: item.template_version || '', launch_kind: appLaunchKind(item),
    favorite: item.favorite === true, sort_order: Number(item.sort_order || 0), channel: item,
  }));
}
function createFixtureTunnel(data) {
  const { operation_id, expected_revision, ...fields } = data;
  const revision = Number(expected_revision || 0) + 1;
  const created = { channel_id: `ch_created_${fixture.tunnels.length + 1}`, ...fields, enabled: true, desired_revision: revision, observed_revision: Number(expected_revision || 0) };
  created.app_id = `app_${created.channel_id.replace(/^ch_/, '')}`;
  if (created.type === 'tcp') {
    if (!created.remote_port) created.remote_port = 37300 + fixture.tunnels.filter((item) => item.type === 'tcp').length;
    created.custom_domain = '';
    created.public_endpoint = `127.0.0.1:${created.remote_port}`;
    if (created.template_id === 'ssh') created.launch_command = `ssh -p ${created.remote_port} ${created.username_hint ? `${created.username_hint}@` : ''}127.0.0.1`;
  }
  fixture.tunnels.push(created);
  return { created, revision, operation_id };
}

function monitorPayload() {
  let todayIn = 0;
  let todayOut = 0;
  let verifiedCount = 0;
  const channels = fixture.tunnels.map((item, index) => {
    const input = 2048 * (index + 1);
    const output = 1024 * (index + 1);
    todayIn += input;
    todayOut += output;
    const channel = { channel_id: item.channel_id || item.tunnel_id, device_id: item.device_id, name: item.name, traffic_in: input, traffic_out: output, proxy_registered: true, stats_available: true };
    if (fixture.verified[item.channel_id || item.tunnel_id]) {
      channel.external_probe = fixture.verified[item.channel_id || item.tunnel_id];
      channel.external_verified = fixture.verified[item.channel_id || item.tunnel_id].reachable;
      if (channel.external_verified) verifiedCount += 1;
    }
    return channel;
  });
  return { generated_at: '2026-11-25T08:00:00Z', totals: { today_in: todayIn, today_out: todayOut, channel_count: channels.length, verified_count: verifiedCount }, channels };
}
let projectPort;

function json(res, status, value) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`${JSON.stringify(value)}\n`);
}
function apiError(res, status, code, message) { json(res, status, { error: { code, message } }); }
function authorized(req) { return req.headers.authorization === 'Bearer test-admin-token'; }
async function body(req) {
  let text = '';
  for await (const chunk of req) text += chunk;
  return text ? JSON.parse(text) : {};
}
function staticFile(res, root, name) {
  const file = path.resolve(root, name || 'index.html');
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) { res.writeHead(404); res.end('not found'); return; }
  res.writeHead(200, { 'Content-Type': mime[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
  fs.createReadStream(file).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  // 真实 fnOS 统一网关把完整前缀路径转发给应用；fixture 同样在前缀下提供连接端本地 API。
  const route = (url.pathname === '/app/yunqiao-connector' || url.pathname.startsWith('/app/yunqiao-connector/'))
    ? (url.pathname.slice('/app/yunqiao-connector'.length) || '/')
    : url.pathname;
  try {
    if (url.pathname === '/manager' || url.pathname === '/connector' || url.pathname === '/app/yunqiao-manager' || url.pathname === '/app/yunqiao-connector') { res.writeHead(302, { Location: `${url.pathname}/` }); res.end(); return; }
    if (url.pathname.startsWith('/manager/') || url.pathname.startsWith('/app/yunqiao-manager/')) {
      const offset = url.pathname.startsWith('/app/') ? '/app/yunqiao-manager/'.length : '/manager/'.length;
      staticFile(res, managerRoot, decodeURIComponent(url.pathname.slice(offset))); return;
    }
    if ((url.pathname.startsWith('/connector/') || url.pathname.startsWith('/app/yunqiao-connector/')) && !route.startsWith('/api/')) {
      const offset = url.pathname.startsWith('/app/') ? '/app/yunqiao-connector/'.length : '/connector/'.length;
      staticFile(res, connectorRoot, decodeURIComponent(url.pathname.slice(offset))); return;
    }
    if (url.pathname === '/') { staticFile(res, managerRoot, 'index.html'); return; }
    if (url.pathname.startsWith('/setup/')) { staticFile(res, managerRoot, 'index.html'); return; }
    if (route === '/api/auth/status' && req.method === 'GET') { json(res, 200, { setup_required: fixture.setupRequired }); return; }
    if (route === '/api/auth/setup' && req.method === 'POST') {
      const data = await body(req);
      if (data.password !== data.password_confirm) { apiError(res, 400, 'password_mismatch', '密码不一致'); return; }
      fixture.setupRequired = false;
      json(res, 200, { token: 'test-admin-token', token_type: 'Bearer', public_url: data.public_url }); return;
    }
    if (route === '/api/auth/login' && req.method === 'POST') {
      const data = await body(req);
      if (data.password !== 'x') { apiError(res, 401, 'unauthorized', '密码错误'); return; }
      json(res, 200, { token: 'test-admin-token', token_type: 'Bearer' }); return;
    }
    if (route === '/api/health' && req.method === 'GET') {
      json(res, 200, { status: 'ok', role: 'manager', frpConnected: false, engineState: 'not_started', frp_version: '0.0.0-health-test', frp_sha256: 'a'.repeat(64) }); return;
    }
    if (route === '/api/status' && req.method === 'GET') { json(res, 200, fixture.connectorStatus); return; }
    if (route === '/api/pair' && req.method === 'POST') {
      const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
      if (fixture.pairError) { apiError(res, 410, 'enrollment_expired', '测试：绑定材料已过期'); return; }
      fixture.connectorStatus = { bound: true, deviceId: 'dev_connector', relayInstanceId: 'relay_connector', managerOnline: true, manager_url: data.manager_url, last_pair_path: url.pathname, version: 'test-connector', frpConnected: false, engineState: 'not_started', desiredRevision: 4, observedRevision: 3, tunnels: [{ name: '只读测试通道', local_ip: '127.0.0.1', local_port: 8080, public_url: 'http://read.test:37200' }] };
      json(res, 200, { bound: true }); return;
    }
    if (route === '/api/rebind' && req.method === 'POST') {
      const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
      if (fixture.rebindError) { apiError(res, 409, 'rebind_conflict', '测试：重新绑定冲突'); return; }
      fixture.connectorStatus = { ...fixture.connectorStatus, version: 'test-rebound', manager_url: data.manager_url };
      json(res, 200, { bound: true }); return;
    }
    if (route === '/api/unbind' && req.method === 'POST') {
      requests.push({ method: req.method, path: url.pathname, body: {} });
      fixture.connectorStatus = { bound: false, version: 'test-connector', frpConnected: false, engineState: 'not_started' };
      json(res, 200, fixture.connectorStatus); return;
    }
    if (route.startsWith('/api/')) {
      if (!authorized(req)) { apiError(res, 401, 'unauthorized', '测试：管理员令牌无效'); return; }
      if (route === '/api/v1/devices' && req.method === 'GET') { json(res, 200, { devices: fixture.devices }); return; }
      if (route === '/api/v1/enrollments' && req.method === 'POST') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        if (fixture.enrollmentError) { apiError(res, 503, 'enrollment_unavailable', '测试：暂时无法生成'); return; }
        json(res, 201, { manager_url: 'https://manager.test', enrollment_id: 'enr_test', secret: 'test-only-secret-not-a-real-credential-0000', expires_at: '2026-11-25T16:00:00Z' }); return;
      }
      if (route === '/api/v1/app-templates' && req.method === 'GET') { json(res, 200, { templates: [{ id: 'ssh', version: '1', protocol: 'tcp', default_port: 22, fields: [{ name: 'username_hint', type: 'username' }] }, { id: 'rdp', version: '1', protocol: 'tcp', default_port: 3389, fields: [{ name: 'display_mode', type: 'select' }] }] }); return; }
      if (route === '/api/v1/tunnels' && req.method === 'GET') { json(res, 200, { tunnels: fixture.tunnels }); return; }
      if (route === '/api/v1/monitor' && req.method === 'GET') { json(res, 200, monitorPayload()); return; }
      const verifyMatch = route.match(/^\/api\/v1\/tunnels\/([^/]+)\/verify$/);
      if (verifyMatch && req.method === 'POST') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        const probe = { source: 'manager_external_http', url: 'http://app.test:37200/', reachable: true, status_code: 200, latency_ms: 42, checked_at: '2026-11-25T08:00:00Z', error: '' };
        fixture.verified[verifyMatch[1]] = probe;
        json(res, 200, probe); return;
      }
      const toggleMatch = route.match(/^\/api\/v1\/tunnels\/([^/]+)\/(enable|disable)$/);
      if (toggleMatch && req.method === 'POST') {
        requests.push({ method: req.method, path: url.pathname, body: {}, operation_id: req.headers['idempotency-key'], expected_revision: req.headers['if-match'] });
        let saved;
        fixture.tunnels = fixture.tunnels.map((item) => {
          if ((item.channel_id || item.tunnel_id) !== toggleMatch[1]) return item;
          saved = { ...item, enabled: toggleMatch[2] === 'enable', desired_revision: Number(item.desired_revision || 0) + 1 };
          return saved;
        });
        json(res, 200, { channel: saved, channels: fixture.tunnels, revision: saved?.desired_revision, operation_id: req.headers['idempotency-key'] }); return;
      }
      const tunnelMatch = route.match(/^\/api\/v1\/tunnels\/([^/]+)$/);
      if (tunnelMatch && req.method === 'PUT') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        fixture.tunnels = fixture.tunnels.map((item) => (item.channel_id || item.tunnel_id) === tunnelMatch[1] ? { ...item, ...data } : item);
        const saved = fixture.tunnels.find((item) => (item.channel_id || item.tunnel_id) === tunnelMatch[1]);
        json(res, 200, { channel: saved, channels: fixture.tunnels, revision: 4, operation_id: data.operation_id }); return;
      }
      if (tunnelMatch && req.method === 'DELETE') {
        requests.push({ method: req.method, path: url.pathname, body: {} });
        fixture.tunnels = fixture.tunnels.filter((item) => (item.channel_id || item.tunnel_id) !== tunnelMatch[1]);
        json(res, 200, { channels: fixture.tunnels, revision: 5 }); return;
      }
      if (route === '/api/v1/tunnels' && req.method === 'POST') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        if (fixture.tunnelError === 'port_conflict') { apiError(res, 409, 'port_conflict', '测试：TCP 端口已被占用'); return; }
        if (fixture.tunnelError) { apiError(res, 422, 'custom_domain_conflict', '测试：域名已被使用'); return; }
        const { created, revision, operation_id } = createFixtureTunnel(data);
        json(res, 201, { channel: created, revision, operation_id }); return;
      }
      const revoke = route.match(/^\/api\/v1\/devices\/([^/]+)\/revoke$/);
      if (revoke && req.method === 'POST') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        fixture.devices = fixture.devices.map((item) => item.device_id === revoke[1] ? { ...item, status: 'revoked', relay_instance: { ...item.relay_instance, engine_state: 'stopped' } } : item);
        json(res, 200, { status: 'revoked' }); return;
      }
      if (route === '/api/v1/apps' && req.method === 'GET') {
        const query = (url.searchParams.get('query') || '').toLowerCase();
        const deviceID = url.searchParams.get('device_id') || '';
        const apps = appRecords().filter((app) => (!deviceID || app.device_id === deviceID) && (!query || `${app.name} ${app.template_id} ${app.launch_kind}`.toLowerCase().includes(query)));
        json(res, 200, { apps, next_cursor: '', total: apps.length }); return;
      }
      if (route === '/api/v1/apps' && req.method === 'POST') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        if (fixture.tunnelError) { apiError(res, 409, 'port_conflict', '测试：端口冲突'); return; }
        const { created, revision, operation_id } = createFixtureTunnel(data);
        const app = appRecords().find((item) => item.channel_id === created.channel_id);
        json(res, 201, { app, channel: created, revision, operation_id }); return;
      }
      const appLaunch = route.match(/^\/api\/v1\/apps\/([^/]+)\/launch$/);
      if (appLaunch && req.method === 'POST') {
        requests.push({ method: req.method, path: url.pathname, body: {} });
        const app = appRecords().find((item) => item.id === appLaunch[1]);
        if (!app) { apiError(res, 404, 'not_found', '应用不存在'); return; }
        const item = fixture.tunnels.find((entry) => (entry.channel_id || entry.tunnel_id) === app.channel_id);
        const result = { app_id: app.id, channel_id: app.channel_id, kind: app.launch_kind, endpoint: item.public_endpoint || '', state: item.state || 'pending', revision: item.desired_revision, expires_at: '2026-11-25T08:01:00Z' };
        if (app.launch_kind === 'browser') result.endpoint = item.public_url || `http://${item.custom_domain}`;
        if (app.launch_kind === 'command') result.command = item.launch_command;
        if (app.launch_kind === 'file') { result.file_url = `/api/v1/apps/${app.id}/launch-file?format=rdp`; result.launch_token = 'l'.repeat(64); }
        json(res, 200, result); return;
      }
      const appMatch = route.match(/^\/api\/v1\/apps\/([^/]+)$/);
      if (appMatch && req.method === 'PATCH') {
        const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
        fixture.tunnels = fixture.tunnels.map((item) => (item.app_id || `app_${(item.channel_id || item.tunnel_id).replace(/^ch_/, '')}`) === appMatch[1] ? { ...item, ...(data.favorite !== undefined ? { favorite: data.favorite } : {}), ...(data.sort_order !== undefined ? { sort_order: data.sort_order } : {}), ...(data.name ? { name: data.name } : {}) } : item);
        json(res, 200, { app: appRecords().find((item) => item.id === appMatch[1]), revision: data.expected_revision || 0, operation_id: data.operation_id }); return;
      }
      if (appMatch && req.method === 'DELETE') {
        requests.push({ method: req.method, path: url.pathname, body: {} });
        fixture.tunnels = fixture.tunnels.filter((item) => (item.app_id || `app_${(item.channel_id || item.tunnel_id).replace(/^ch_/, '')}`) !== appMatch[1]);
        json(res, 200, { deleted: true }); return;
      }
      const rdpLaunch = route.match(/^\/api\/v1\/apps\/([^/]+)\/launch-file$/);
      if (rdpLaunch && req.method === 'GET') {
        requests.push({ method: req.method, path: url.pathname, query: url.search, app_id: rdpLaunch[1], authorized: true });
        const content = Buffer.from('\ufeffscreen mode id:i:2\r\nfull address:s:127.0.0.1:37302\r\nprompt for credentials:i:1\r\n', 'utf16le');
        res.writeHead(200, { 'Content-Type': 'application/rdp', 'Content-Disposition': 'attachment; filename="yunqiao-test.rdp"', 'Cache-Control': 'no-store' });
        res.end(content); return;
      }
      if (route === '/api/v1/diagnostics' && ['POST', 'GET'].includes(req.method)) {
        const fullStages = [
          { stage: 1, status: 'passed', message: '测试：本地服务已响应', evidence: 'fixture only', source: '测试采集器' },
          { stage: 2, status: 'passed', message: '测试：连接端状态已读取', evidence: 'fixture only', source: '测试采集器' },
          { stage: 3, status: 'passed', message: '测试：实例状态已读取', evidence: 'fixture only', source: '测试采集器' },
          { stage: 4, status: 'passed', message: '测试：注册状态已读取', evidence: 'fixture only', source: '测试采集器' },
          { stage: 5, status: 'unverified', message: '未配置外部探测', evidence: '没有外部探测证据' },
        ];
        if (req.method === 'POST') {
          const data = await body(req); requests.push({ method: req.method, path: url.pathname, body: data });
          json(res, 201, { task: { task_id: 'diag_test' }, status: 'leased', stages: [{ stage: 1, status: 'not_run' }, { stage: 2, status: 'not_run' }, ...fullStages.slice(2)] });
        } else {
          requests.push({ method: req.method, path: url.pathname, body: {} });
          json(res, 200, { task: { task_id: 'diag_test' }, status: 'leased', stages: fullStages });
        }
        return;
      }
      if (route === '/api/v1/audit' && req.method === 'GET') { json(res, 200, { audit: fixture.audit }); return; }
      apiError(res, 404, 'not_found', '测试：接口不存在'); return;
    }
    res.writeHead(404); res.end('not found');
  } catch (error) {
    apiError(res, 500, 'test_server_error', error.message);
  }
});

let base;
let chromePort;
let chrome;
let profile;
let serverStarted = false;
let fatalError = null;
const cleanupErrors = [];
const portsReleased = { fixture: null, chrome: null };

try {
  projectPort = await findAvailablePort();
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(projectPort, TEST_HOST, resolve); });
  serverStarted = true;
  base = `http://${TEST_HOST}:${projectPort}`;
  // The fixture listener is already bound; exclude it explicitly as well as
  // probing so DevTools never shares its port or falls back to an ephemeral one.
  chromePort = await findAvailablePort({ exclude: [projectPort] });
  profile = cacheTempDir(projectRoot, 'browser-ui-chrome-profile');
  const executable = process.env.CHROME_PATH || path.join(projectRoot, 'prototype/chrome-no-sandbox.sh');
  chrome = spawnTracked(executable, [
    '--headless=new', `--remote-debugging-address=${TEST_HOST}`, `--remote-debugging-port=${chromePort}`,
    `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--mute-audio', '--disable-gpu',
    '--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--window-size=1440,900', 'about:blank',
  ], { label: 'browser-ui-chrome', stdio: ['ignore', 'ignore', 'pipe'] });
  let wsUrl;
  const browserStderr = [];
  chrome.child.stderr.on('data', (chunk) => {
    const text = String(chunk);
    const match = text.match(/DevTools listening on (ws:\/\/\S+)/);
    if (match) wsUrl = match[1];
    if (!text.includes('DevTools listening')) browserStderr.push(text.trim());
  });
  const started = Date.now();
  while (!wsUrl && Date.now() - started < 30000) {
    if (chrome.error) throw new Error(`not_run: Chromium 启动失败: ${chrome.error.message}`);
    if (chrome.exit) throw new Error(`not_run: Chromium 提前退出 (${chrome.exit.code ?? chrome.exit.signal}): ${browserStderr.join('\n')}`);
    await sleep(100);
  }
  if (!wsUrl) throw new Error(`not_run: Chromium 未提供 DevTools ${TEST_HOST}:${chromePort}: ${browserStderr.join('\n')}`);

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
const cdp = new Cdp();
await cdp.connect();
const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank', newWindow: true });
const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
await cdp.send('Page.enable', {}, sessionId);
await cdp.send('Runtime.enable', {}, sessionId);
async function evaluate(expression) {
  const response = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId);
  if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description || response.exceptionDetails.text);
  return response.result?.value;
}
async function viewport(width, height = 900) {
  await cdp.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 }, sessionId);
  await sleep(150);
}
async function goto(route) {
  await cdp.send('Page.navigate', { url: `${base}/${route}` }, sessionId);
  await sleep(400);
}
async function click(selector) {
  const found = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
  if (!found) throw new Error(`找不到点击目标 ${selector}: ${await evaluate('document.body.innerText')}`);
  await sleep(100);
}
async function setValue(selector, value) {
  const changed = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  if (!changed) throw new Error(`找不到输入目标 ${selector}`);
  await sleep(70);
}
async function pressKey(key, code, virtualKey) {
  const text = key === 'Enter' ? '\r' : (key.length === 1 ? key : '');
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, text, windowsVirtualKeyCode: virtualKey, nativeVirtualKeyCode: virtualKey }, sessionId);
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: virtualKey, nativeVirtualKeyCode: virtualKey }, sessionId);
  await sleep(100);
}
async function waitFor(expression, timeout = 6000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (await evaluate(expression)) return true;
    await sleep(80);
  }
  throw new Error(`等待条件超时: ${expression}\n${await evaluate('document.body.innerText')}`);
}
async function check(name, expression) {
  const value = await evaluate(expression);
  results.push({ name, pass: !!value, value: !!value });
  return !!value;
}
async function shot(name) {
  await evaluate(`document.querySelector('#toast-region')?.replaceChildren(); document.activeElement?.blur(); window.scrollTo(0, 0); true`);
  await sleep(80);
  const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }, sessionId);
  fs.writeFileSync(path.join(evidenceDir, name), Buffer.from(data, 'base64'));
}

  await viewport(1440, 900);
  await goto('');
  await waitFor(`document.querySelector('#setup-password')`);
  await check('首次安装显示密码与管理中心地址设置', `document.querySelector('#setup-password') && document.querySelector('#setup-public-url') && !document.querySelector('#admin-token')`);
  await check('manager 设备位于访问通道之前且无独立诊断菜单', `document.querySelectorAll('.nav-item').length === 5 && document.querySelectorAll('.nav-item')[1].dataset.route === 'devices' && document.querySelectorAll('.nav-item')[2].dataset.route === 'apps' && document.querySelectorAll('.nav-item')[3].dataset.route === 'tunnels' && !document.querySelector('[data-route="diagnostics"]')`);
  await setValue('#setup-password', 'x');
  await setValue('#setup-password-confirm', 'different-password');
  await click('#login-submit');
  await waitFor(`document.querySelector('#login-error')?.innerText.includes('password_mismatch')`);
  await setValue('#setup-password', 'x');
  await setValue('#setup-password-confirm', 'x');
  await click('#login-submit');
  await waitFor(`!document.querySelector('#app-shell').hidden && document.querySelector('.monitor-stats')`);
  await check('首次设置后自动登录', `!document.querySelector('#setup-password')`);
  await click('[data-action="logout"]');
  await waitFor(`document.querySelector('#admin-password')`);
  await setValue('#admin-password', 'wrong-password');
  await click('#login-submit');
  await waitFor(`document.querySelector('#login-error')?.innerText.includes('unauthorized')`);
  await check('错误密码返回 401 且不进入控制台', `!document.querySelector('#login-error').hidden && document.querySelector('#app-shell').hidden`);
  await setValue('#admin-password', 'x');
  await click('#login-submit');
  await waitFor(`!document.querySelector('#app-shell').hidden && document.querySelector('.monitor-stats')`);
  await check('管理中心运行状态使用中文', `document.querySelector('#health-label').innerText.includes('未启动')`);
  await check('Admin token 仅写入 sessionStorage', `sessionStorage.getItem('yunqiao.manager.admin-token') === 'test-admin-token' && localStorage.getItem('yunqiao.manager.admin-token') === null`);
  await check('首页展示真实流量统计与通道对比图', `document.querySelector('.monitor-stats') && document.querySelector('.traffic-list') && document.querySelector('.monitor-stats').innerText.includes('今日输入') && document.querySelector('.monitor-stats').innerText.includes('今日输出')`);
  await check('自动验证等待首次探测不伪造通过', `document.querySelector('.verification-list').innerText.includes('等待首次自动探测')`);
  await check('1440 监控首页无横向溢出', `document.documentElement.scrollWidth <= innerWidth`);
  await check('流量对比图无内部横向滚动', `(() => { const list = document.querySelector('.traffic-list'); return list && list.scrollWidth <= list.clientWidth + 1; })()`);
  await click('[data-action="verify-tunnel"]');
  await waitFor(`document.querySelector('#toast-region').innerText.includes('外部验证通过')`);
  await waitFor(`document.querySelector('.verification-list').innerText.includes('外部已验证')`);
  await check('立即验证由真实 HTTP 响应更新状态', `document.querySelector('.verification-list').innerText.includes('HTTP 200') && document.querySelector('.verification-list').innerText.includes('42 ms')`);
  await shot('manager-dashboard-1440.png');

  await click('[data-route="devices"]');
  await waitFor(`document.querySelector('.device-table')`);
  await check('设备管理仅保留操作与设备表格', `!document.querySelector('#main-content').innerText.includes('完整绑定材料') && !document.querySelector('#main-content').innerText.includes('实例隔离') && !document.querySelector('#main-content').innerText.includes('撤销边界') && !!document.querySelector('.device-table')`);
  await shot('manager-devices-1440.png');
  await click('[data-action="add-device"]');
  fixture.enrollmentError = true;
  await click('[data-action="generate-enrollment"]');
  await waitFor(`document.querySelector('#dialog-content').innerText.includes('enrollment_unavailable')`);
  await check('材料生成错误后按钮可重试', `!document.querySelector('[data-action="generate-enrollment"]').disabled && document.querySelector('[data-action="generate-enrollment"]').innerText.includes('生成一次性材料')`);
  fixture.enrollmentError = false;
  await click('[data-action="generate-enrollment"]');
  await waitFor(`document.querySelector('#material-secret')`);
  await check('材料包含四个正式字段与复制操作', `['manager_url','enrollment_id','secret','expires_at'].every(id => document.querySelector('#material-' + id)?.value && document.querySelector('#material-' + id).value !== '未提供') && document.querySelectorAll('#dialog-content [data-action="copy"]').length === 5`);
  await check('一键复制接入材料按钮包含三行完整材料', `(() => { const btn = document.querySelector('#dialog-content .material-actions [data-action="copy"]'); if (!btn) return false; const lines = btn.dataset.value.split('\\n').map(s => s.trim()).filter(Boolean); return lines.length === 3 && lines[0].startsWith('https://manager.test') && lines[1] === 'enr_test' && lines[2] === 'test-only-secret-not-a-real-credential-0000'; })()`);
  await check('绑定秘密未进入 localStorage', `Object.values(localStorage).every(value => !String(value).includes('test-only-secret'))`);
  await evaluate(`window.__copiedText = ''; Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject(new Error('clipboard denied')) } }); document.execCommand = (command) => { window.__copiedText = document.activeElement?.value || ''; return command === 'copy'; };`);
  await click('#dialog-content .material-actions [data-action="copy"]');
  await waitFor(`window.__copiedText.split('\\n').map(s => s.trim()).filter(Boolean).length === 3`);
  await check('Clipboard 被拒绝时仍成功复制三行接入材料且提示位于弹窗上层', `window.__copiedText.startsWith('https://manager.test') && window.__copiedText.split('\\n')[1] === 'enr_test' && document.querySelector('#task-dialog .dialog-toast-region .toast') && !document.querySelector('#toast-region .toast')`);
  await click('#dialog-content [data-action="close-dialog"]');
  await check('关闭后秘密 DOM 被清除', `!document.body.innerText.includes('test-only-secret')`);

  fixture.devices.push({ ...device(), device_id: 'dev_alt', name: '备用设备', management_state: 'offline', relay_instance: { ...device().relay_instance, relay_instance_id: 'relay_alt', vhost_http_port: 37201 } });
  fixture.devices.push({ ...device(), device_id: 'dev_revoked', name: '已撤销设备', status: 'revoked', revoked: true, relay_instance: { ...device().relay_instance, engine_state: 'stopped' } });
  await click('[data-action="refresh-devices"]');
  await waitFor(`document.querySelector('#main-content').innerText.includes('备用设备')`);
  await check('备用设备 offline 不误报管理在线', `document.querySelector('#main-content').innerText.includes('备用设备') && document.querySelector('#main-content').innerText.includes('管理离线')`);
  await click('[data-action="new-tunnel"]');
  await check('新建通道在弹窗中打开', `document.querySelector('#task-dialog').open && document.querySelector('#task-dialog #tunnel-form') && !document.querySelector('#create-tunnel-panel')`);
  await check('新建通道不显示已撤销设备', `!document.querySelector('#tunnel-device').innerText.includes('dev_revoked') && document.querySelector('#tunnel-device').innerText.includes('dev_test')`);
  await check('访问通道页面不显示顶部说明', `!document.querySelector('.page-heading p')`);
  await setValue('#tunnel-name', '新建测试服务');
  await evaluate(`document.querySelector('#local-port').focus()`);
  for (const digit of '18080') await pressKey(digit, `Digit${digit}`, digit.charCodeAt(0));
  const typedPort = await evaluate(`document.querySelector('#local-port').value`);
  results.push({ name: '本地端口连续输入 18080 不倒序', pass: typedPort === '18080', value: typedPort });
  await setValue('#local-port', '8096');
  await setValue('#custom-domain', 'NEW.Example.COM.');
  fixture.tunnelError = true;
  await click('#create-tunnel-submit');
  await waitFor(`document.querySelector('#tunnel-form-error')?.innerText.includes('custom_domain_conflict')`);
  await check('通道创建 HTTP 错误不伪装成功且可重试', `document.querySelector('#task-dialog').open && !document.querySelector('#create-tunnel-submit').disabled && document.querySelector('#create-tunnel-submit').innerText.includes('创建访问通道') && document.querySelector('#task-dialog #tunnel-form')`);
  fixture.tunnelError = false;
  await click('#create-tunnel-submit');
  await waitFor(`document.querySelector('#app-shell').innerText.includes('新建测试服务') && !document.querySelector('#task-dialog').open`);
  await check('新建成功后页面层提示可见', `document.querySelector('#toast-region').innerText.includes('访问通道已创建') && !document.querySelector('#task-dialog .dialog-toast-region .toast')`);
  const tunnelPost = requests.find((item) => item.path === '/api/v1/tunnels' && !fixture.tunnelError && item.body.name === '新建测试服务');
  results.push({ name: '通道 POST 使用协议及事务字段并规范化域名', pass: !!tunnelPost && JSON.stringify(Object.keys(tunnelPost.body).sort()) === JSON.stringify(['custom_domain','device_id','expected_revision','local_ip','local_port','name','note','operation_id','type']) && tunnelPost.body.custom_domain === 'new.example.com' && tunnelPost.body.local_port === 8096 && tunnelPost.body.type === 'http' && tunnelPost.body.operation_id.startsWith('op_'), value: tunnelPost ? { fields: Object.keys(tunnelPost.body).sort(), custom_domain: tunnelPost.body.custom_domain, local_port: tunnelPost.body.local_port } : null });
  await check('创建后公网 URL 使用实例 vhost 端口且未验证', `document.querySelector('#main-content').innerText.includes('new.example.com:37200') && document.querySelector('#main-content').innerText.includes('未外部验证')`);
  await check('通道列表使用紧凑单行且操作完整', `document.querySelector('.tunnel-table') && !document.querySelector('.tunnel-item') && document.querySelectorAll('[data-action="edit-tunnel"]').length >= 1 && document.querySelectorAll('[data-action="delete-tunnel"]').length >= 1`);
  await click('[data-action="new-tunnel"]');
  await check('新建通道在弹窗中打开', `document.querySelector('#task-dialog').open && document.querySelector('#task-dialog #tunnel-form') && !document.querySelector('#create-tunnel-panel')`);
  await check('添加和编辑表单使用左右分区', `document.querySelector('.tunnel-form-split .tunnel-public-zone') && document.querySelector('.tunnel-form-split .tunnel-local-zone')`);
  await shot('manager-tunnel-form-1440.png');
  await setValue('#custom-domain', 'device-switch.example.com');
  await evaluate(`(() => { const select = document.querySelector('#tunnel-device'); select.value = 'dev_alt'; select.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await check('弹窗切换设备后刷新公网预览', `document.querySelector('#public-preview').innerText.includes('device-switch.example.com:37201')`);
  await setValue('#tunnel-name', 'IP 端口测试服务');
  await setValue('#local-port', '8097');
  await setValue('#custom-domain', '203.0.113.10:37001');
  results.push({ name: 'IP 加显式端口实时预览', ...(await evaluate(`(() => { const text = document.querySelector('#tunnel-form').innerText; return { pass: text.includes('http://203.0.113.10:37001'), value: text }; })()`)) });
  await click('#create-tunnel-submit');
  await waitFor(`!document.querySelector('#task-dialog').open && document.querySelector('#main-content').innerText.includes('IP 端口测试服务')`);
  const ipPortPost = requests.filter((item) => item.path === '/api/v1/tunnels' && item.body.name === 'IP 端口测试服务').at(-1);
  results.push({ name: 'IP 加显式端口保留在正式 POST', pass: ipPortPost?.body.custom_domain === '203.0.113.10:37001', value: ipPortPost?.body || null });
  await check('IP 端口通道保留自定义公网端口', `document.querySelector('#main-content').innerText.includes('203.0.113.10:37001')`);
  const editID = fixture.tunnels.find((item) => item.name === 'IP 端口测试服务').channel_id || fixture.tunnels.find((item) => item.name === 'IP 端口测试服务').tunnel_id;
  await click(`[data-action="edit-tunnel"][data-id="${editID}"]`);
  await check('编辑表单回填通道配置', `document.querySelector('#tunnel-name').value === 'IP 端口测试服务' && document.querySelector('#custom-domain').value === '203.0.113.10:37001'`);
  await setValue('#local-port', '8098');
  await setValue('#custom-domain', '203.0.113.10:37002');
  await click('#create-tunnel-submit');
  await waitFor(`!document.querySelector('#task-dialog').open`);
  await check('编辑成功后页面层提示可见', `document.querySelector('#toast-region').innerText.includes('访问通道已更新') && !document.querySelector('#task-dialog .dialog-toast-region .toast')`);
  const editPost = requests.find((item) => item.path === `/api/v1/tunnels/${editID}` && item.method === 'PUT');
  results.push({ name: '编辑通道通过 PUT 更新配置', pass: editPost?.body.local_port === 8098 && editPost?.body.custom_domain === '203.0.113.10:37002', value: editPost || null });
  await evaluate(`window.confirm = () => true`);
  await click(`[data-action="delete-tunnel"][data-id="${editID}"]`);
  await waitFor(`!document.querySelector('#main-content').innerText.includes('IP 端口测试服务')`);
  const deletePost = requests.find((item) => item.path === `/api/v1/tunnels/${editID}` && item.method === 'DELETE');
  results.push({ name: '删除通道通过 DELETE 移除配置', pass: !!deletePost && !fixture.tunnels.some((item) => (item.channel_id || item.tunnel_id) === editID), value: deletePost || null });

  await click('[data-action="new-tunnel"]');
  await evaluate(`(() => { const select = document.querySelector('#tunnel-type'); select.value = 'tcp'; select.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await check('TCP 表单显示远端端口且不要求 HTTP 域名', `!!document.querySelector('#remote-port') && !document.querySelector('#custom-domain') && document.querySelector('#public-preview').innerText.includes('自动分配')`);
  await setValue('#tunnel-name', 'TCP SSH 测试');
  await setValue('#local-ip', '::1');
  await setValue('#local-port', '22');
  await click('#create-tunnel-submit');
  await waitFor(`!document.querySelector('#task-dialog').open && document.querySelector('#main-content').innerText.includes('TCP SSH 测试')`);
  const tcpID = fixture.tunnels.find((item) => item.name === 'TCP SSH 测试').channel_id;
  const tcpPost = requests.filter((item) => item.path === '/api/v1/tunnels' && item.body.name === 'TCP SSH 测试').at(-1);
  results.push({ name: 'TCP 自动分配由后端返回且不提交伪造端口', pass: tcpPost?.body.type === 'tcp' && !Object.hasOwn(tcpPost.body, 'remote_port') && fixture.tunnels.find((item) => item.channel_id === tcpID)?.remote_port === 37300, value: tcpPost?.body || null });
  await check('TCP 列表显示主机端口且不生成 HTTP 链接', `(() => { const row = document.querySelector('[data-tunnel-id="${tcpID}"]'); return row && row.innerText.includes('127.0.0.1:37300') && row.querySelectorAll('a.public-address').length === 0; })()`);
  await click(`[data-action="toggle-tunnel"][data-id="${tcpID}"]`);
  await waitFor(`document.querySelector('[data-tunnel-id="${tcpID}"]')?.innerText.includes('已停用')`);
  const disablePost = requests.find((item) => item.path === `/api/v1/tunnels/${tcpID}/disable`);
  results.push({ name: 'TCP 停用携带幂等键和版本 CAS', pass: disablePost?.operation_id?.startsWith('op_') && disablePost?.expected_revision !== undefined && fixture.tunnels.find((item) => item.channel_id === tcpID)?.enabled === false, value: disablePost || null });
  await click(`[data-action="toggle-tunnel"][data-id="${tcpID}"]`);
  await waitFor(`document.querySelector('[data-tunnel-id="${tcpID}"]')?.innerText.includes('未外部验证')`);
  results.push({ name: 'TCP 可重新启用并保留原分配端口', pass: fixture.tunnels.find((item) => item.channel_id === tcpID)?.enabled === true && fixture.tunnels.find((item) => item.channel_id === tcpID)?.remote_port === 37300 });

  await click('[data-action="new-tunnel"]');
  await evaluate(`(() => { const select = document.querySelector('#tunnel-type'); select.value = 'tcp'; select.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await setValue('#tunnel-name', 'TCP 冲突保留');
  await setValue('#local-port', '22');
  await setValue('#remote-port', '37300');
  await setValue('#tunnel-note', '草稿备注保留');
  fixture.tunnelError = 'port_conflict';
  await click('#create-tunnel-submit');
  await waitFor(`document.querySelector('#tunnel-form-error')?.innerText.includes('port_conflict')`);
  const conflictPreserved = await evaluate(`document.querySelector('#tunnel-name').value === 'TCP 冲突保留' && document.querySelector('#remote-port').value === '37300'`);
  results.push({ name: 'TCP 409 后保留输入且不新增通道', pass: conflictPreserved === true && !fixture.tunnels.some((item) => item.name === 'TCP 冲突保留'), value: conflictPreserved });
  const readTunnelDraft = `(() => ({
    open: document.querySelector('#task-dialog').open,
    name: document.querySelector('#tunnel-name')?.value,
    type: document.querySelector('#tunnel-type')?.value,
    localIP: document.querySelector('#local-ip')?.value,
    localPort: document.querySelector('#local-port')?.value,
    remotePort: document.querySelector('#remote-port')?.value,
    note: document.querySelector('#tunnel-note')?.value,
    error: document.querySelector('#tunnel-form-error')?.innerText || '',
  }))()`;
  const draftRequests = requests.filter((item) => item.body?.name === 'TCP 冲突保留').length;
  const draftIntact = (draft) => draft?.open === true && draft.name === 'TCP 冲突保留' && draft.type === 'tcp'
    && draft.localIP === '127.0.0.1' && draft.localPort === '22' && draft.remotePort === '37300'
    && draft.note === '草稿备注保留' && draft.error.includes('port_conflict')
    && requests.filter((item) => item.body?.name === 'TCP 冲突保留').length === draftRequests;
  await pressKey('Escape', 'Escape', 27);
  const draftAfterEscape = await evaluate(readTunnelDraft);
  results.push({ name: '通道草稿 Escape 不误关闭且保留名称端口与备注', pass: draftIntact(draftAfterEscape), value: draftAfterEscape });
  await click('#task-dialog');
  const draftAfterBackdrop = await evaluate(readTunnelDraft);
  results.push({ name: '通道草稿 backdrop 不误关闭且不重复提交', pass: draftIntact(draftAfterBackdrop), value: draftAfterBackdrop });
  fixture.tunnelError = false;
  await click('[data-action="cancel-tunnel"]');
  await check('通道草稿显式取消仍关闭并清除表单', `!document.querySelector('#task-dialog').open && !document.querySelector('#task-dialog #tunnel-form')`);

  await click('[data-action="new-tunnel"]');
  await evaluate(`(() => { const select = document.querySelector('#tunnel-type'); select.value = 'tcp'; select.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await evaluate(`(() => { const select = document.querySelector('#tunnel-template'); select.value = 'ssh'; select.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await check('SSH 模板显示用户名提示并默认本地 22 端口', `document.querySelector('#local-port').value === '22' && !!document.querySelector('#username-hint') && document.querySelector('#tunnel-template').value === 'ssh'`);
  await setValue('#tunnel-name', 'SSH 模板测试');
  await setValue('#username-hint', 'root');
  await click('#create-tunnel-submit');
  await waitFor(`!document.querySelector('#task-dialog').open && document.querySelector('#main-content').innerText.includes('SSH 模板测试')`);
  const sshID = fixture.tunnels.find((item) => item.name === 'SSH 模板测试').channel_id;
  const sshPost = requests.filter((item) => item.path === '/api/v1/tunnels' && item.body.name === 'SSH 模板测试').at(-1);
  const sshCommandVisible = await evaluate(`document.querySelector('[data-tunnel-id="${sshID}"] [data-label="SSH 命令"]')?.dataset.value === 'ssh -p 37301 root@127.0.0.1'`);
  results.push({ name: 'SSH 创建保存模板版本且展示后端命令', pass: sshPost?.body.template_id === 'ssh' && sshPost?.body.template_version === '1' && sshPost?.body.type === 'tcp' && sshCommandVisible === true, value: sshPost?.body || null });
  await click('[data-action="new-tunnel"]');
  await evaluate(`(() => { const type = document.querySelector('#tunnel-type'); type.value = 'tcp'; type.dispatchEvent(new Event('change', { bubbles: true })); const template = document.querySelector('#tunnel-template'); template.value = 'ssh'; template.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await setValue('#tunnel-name', 'SSH 危险输入');
  await setValue('#username-hint', 'root;id');
  await click('#create-tunnel-submit');
  await check('SSH 危险用户名在前端拒绝且未发送请求', `document.querySelector('#username-hint')?.getAttribute('aria-invalid') === 'true' && !document.querySelector('#task-dialog').open === false`);
  results.push({ name: 'SSH 危险用户名未进入 API 请求', pass: !requests.some((item) => item.body?.name === 'SSH 危险输入') });
  await click('[data-action="cancel-tunnel"]');

  await click('[data-action="new-tunnel"]');
  await evaluate(`(() => { const type = document.querySelector('#tunnel-type'); type.value = 'tcp'; type.dispatchEvent(new Event('change', { bubbles: true })); const template = document.querySelector('#tunnel-template'); template.value = 'rdp'; template.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await check('RDP 模板默认 3389 并提供显示模式', `document.querySelector('#local-port').value === '3389' && document.querySelector('#display-mode')?.value === 'windowed'`);
  await setValue('#tunnel-name', 'RDP 模板测试');
  await setValue('#username-hint', 'HOME\\alice');
  await setValue('#display-mode', 'fullscreen');
  await click('#create-tunnel-submit');
  await waitFor(`!document.querySelector('#task-dialog').open && document.querySelector('#main-content').innerText.includes('RDP 模板测试')`);
  const rdpID = fixture.tunnels.find((item) => item.name === 'RDP 模板测试').channel_id;
  const rdpPost = requests.filter((item) => item.path === '/api/v1/tunnels' && item.body.name === 'RDP 模板测试').at(-1);
  results.push({ name: 'RDP 创建保存 TCP、3389、模板版本和全屏偏好', pass: rdpPost?.body.type === 'tcp' && rdpPost?.body.local_port === 3389 && rdpPost?.body.template_version === '1' && rdpPost?.body.display_mode === 'fullscreen' && !!fixture.tunnels.find((item) => item.channel_id === rdpID)?.app_id, value: rdpPost?.body || null });
  const rdpApp = fixture.tunnels.find((item) => item.channel_id === rdpID).app_id;
  await check('RDP 通道提供鉴权文件下载入口', `document.querySelector('[data-tunnel-id="${rdpID}"] [data-action="download-rdp"]')?.dataset.id === '${rdpApp}'`);
  await click(`[data-action="download-rdp"][data-id="${rdpApp}"]`);
  await waitFor(`document.querySelector('#toast-region').innerText.includes('RDP 连接文件已生成')`);
  results.push({ name: 'RDP 下载通过同源 Bearer API 获取文件', pass: requests.some((item) => item.app_id === rdpApp && item.path === `/api/v1/apps/${rdpApp}/launch-file` && item.query === '?format=rdp') });

  await click('[data-route="apps"]');
  await waitFor(`document.querySelectorAll('.app-card').length >= 4`);
  await check('应用中心展示四类资源及健康边界', `document.querySelectorAll('.app-card').length >= 4 && document.querySelector('#main-content').innerText.includes('不把缺少外部证据描述为可用')`);
  await setValue('#app-search', 'command');
  await check('应用搜索只保留匹配 SSH 卡片', `document.querySelectorAll('.app-card').length === 1 && document.querySelector('.app-card').innerText.includes('SSH 模板测试')`);
  const sshApp = appRecords().find((item) => item.name === 'SSH 模板测试').id;
  await click(`[data-action="favorite-app"][data-id="${sshApp}"]`);
  await waitFor(`document.querySelector('[data-app-id="${sshApp}"] [data-action="favorite-app"]')?.innerText.includes('★')`);
  results.push({ name: '应用收藏通过 PATCH 持久化请求', pass: requests.some((item) => item.path === `/api/v1/apps/${sshApp}` && item.method === 'PATCH' && item.body?.favorite === true) });
  await evaluate(`window.__copiedText = ''; document.execCommand = () => { window.__copiedText = document.activeElement?.value || ''; return true; }`);
  await click(`[data-action="launch-app"][data-id="${sshApp}"]`);
  await waitFor(`window.__copiedText.includes('ssh -p')`);
  await check('应用中心 SSH 启动复制后端命令', `window.__copiedText === 'ssh -p 37301 root@127.0.0.1'`);
  await setValue('#app-search', '');
  await setValue('#app-device-filter', 'dev_alt');
  await check('应用设备筛选提供明确空态', `document.querySelector('.empty-state')?.innerText.includes('没有匹配的应用')`);
  await setValue('#app-device-filter', '');
  const genericApp = appRecords().find((item) => item.name === 'TCP SSH 测试').id;
  await evaluate(`window.__copiedText = ''`);
  await click(`[data-action="launch-app"][data-id="${genericApp}"]`);
  await waitFor(`window.__copiedText.includes('127.0.0.1:37300')`);
  await check('通用 TCP 应用启动复制主机端口', `window.__copiedText === '127.0.0.1:37300'`);
  await evaluate(`window.__openedURL = ''; window.open = (url) => { window.__openedURL = url; return { opener: null }; }`);
  const browserApp = appRecords().find((item) => item.name === '新建测试服务').id;
  await click(`[data-action="launch-app"][data-id="${browserApp}"]`);
  await waitFor(`window.__openedURL.includes('new.example.com')`);
  await check('HTTP 应用启动使用浏览器入口', `window.__openedURL.startsWith('http://new.example.com')`);
  await click(`[data-action="launch-app"][data-id="${rdpApp}"]`);
  await waitFor(`document.querySelector('#toast-region').innerText.includes('RDP 连接文件已生成')`);
  results.push({ name: '应用 RDP 启动使用短时票据头且 URL 无票据', pass: requests.some((item) => item.path === `/api/v1/apps/${rdpApp}/launch`) && !requests.some((item) => item.query?.includes('launch_token')) });
  await shot('manager-tunnels-1440.png');

  await click('[data-route="devices"]');
  await click('[data-action="device-status"]');
  await check('设备状态监测在设备管理弹窗展示', `document.querySelector('#task-dialog').open && document.querySelector('#dialog-content').innerText.includes('设备状态监测') && document.querySelector('#dialog-content').innerText.includes('relay_test')`);
  await click('#task-dialog [data-action="close-dialog"]');
  await click('[data-action="revoke-device"]');
  await check('撤销需要勾选二次确认', `document.querySelector('#confirm-revoke').disabled && document.querySelector('#dialog-content').innerText.includes('停止并禁止拉起')`);
  await click('#revoke-confirm');
  await click('#confirm-revoke');
  await waitFor(`!document.querySelector('#task-dialog').open`);
  await waitFor(`document.querySelector('#main-content').innerText.includes('已撤销')`);
  const revokePost = requests.find((item) => item.path === '/api/v1/devices/dev_test/revoke');
  results.push({ name: '撤销成功由后端响应和刷新状态支持', pass: revokePost?.method === 'POST' && fixture.devices[0].status === 'revoked', value: revokePost ? { method: revokePost.method, path: revokePost.path, refreshedStatus: fixture.devices[0].status } : null });
  await check('撤销不宣称仅凭 token 完成数据面验证', `document.querySelector('#main-content').innerText.includes('页面没有自行推断数据面已停止')`);

  await click('[data-route="tunnels"]');
  await click('[data-action="go-diagnostics"]');
  await check('通道状态监测在弹窗打开且不进入独立诊断页', `document.querySelector('#task-dialog').open && !document.querySelector('[data-route="diagnostics"]')`);
  await click('[data-action="run-diagnostic"]');
  await waitFor(`document.querySelectorAll('.stage').length === 5 && document.querySelector('.stage:last-child').innerText.includes('未验证')`);
  await waitFor(`[...document.querySelectorAll('.stage')].slice(0, 2).every((stage) => stage.innerText.includes('已通过') || stage.innerText.includes('需要处理'))`, 6000);
  await click('[data-action="toggle-stage"][data-stage="5"]');
  await check('诊断展示五段来源与 unverified', `document.querySelectorAll('.stage').length === 5 && document.querySelector('.timeline').innerText.includes('未验证') && document.querySelector('.timeline').innerText.includes('没有外部探测证据') && document.querySelector('.timeline').innerText.includes('采集来源')`);
  const diagnosticPost = requests.find((item) => item.path === '/api/v1/diagnostics');
  results.push({ name: '诊断 POST 提交 channel_id 对应的 tunnel_id', pass: diagnosticPost?.body.tunnel_id === 'ch_test', value: diagnosticPost ? { tunnel_id: diagnosticPost.body.tunnel_id } : null });
  const diagnosticPolled = requests.some((item) => item.method === 'GET' && item.path === '/api/v1/diagnostics');
  const diagnosticStages = await evaluate(`[...document.querySelectorAll('.stage')].slice(0, 2).map((stage) => stage.innerText)`);
  results.push({ name: '弹窗轮询同一任务直至前四段返回', pass: diagnosticPolled && diagnosticStages.every((text) => text.includes('已通过') || text.includes('需要处理')), value: { polled: diagnosticPolled, stages: diagnosticStages.length } });
  await shot('manager-diagnostics-1440.png');
  await click('#task-dialog [data-action="close-dialog"]');

  await click('[data-route="settings"]');
  await check('设置页只显示操作按钮', `document.querySelector('[data-action="refresh-health"]') && document.querySelector('[data-action="toggle-theme"]') && document.querySelector('[data-action="logout"]') && !document.querySelector('#main-content').innerText.includes('界面偏好') && !document.querySelector('#main-content').innerText.includes('验证边界') && !document.querySelector('#main-content').innerText.includes('官方 frp 引擎')`);
  await check('manager 默认使用深色石墨主题', `document.documentElement.dataset.theme === 'dark'`);
  await click('#theme-toggle');
  await check('manager 浅色主题切换生效且只保存主题偏好', `document.documentElement.dataset.theme === 'light' && Object.keys(localStorage).every(key => key === 'yunqiao-theme')`);
  await check('深色设置主题按钮文字不竖排', `document.querySelector('[data-action="toggle-theme"]').getBoundingClientRect().height < 45`);
  await shot('manager-settings-dark-1440.png');
  await click('#theme-toggle');

  for (const width of [768, 390]) {
    await viewport(width, width === 390 ? 844 : 1024);
    for (const route of ['dashboard', 'apps', 'tunnels', 'devices', 'settings']) {
      await evaluate(`location.hash = ${JSON.stringify(`#${route}`)}`);
      await sleep(120);
      await check(`${width} ${route} 无横向溢出`, `document.documentElement.scrollWidth <= innerWidth`);
    }
  }
  await evaluate(`location.hash = '#dashboard'`);
  await sleep(120);
  await shot('manager-dashboard-390.png');
  await evaluate(`document.querySelector('#mobile-menu').focus()`);
  await pressKey('Enter', 'Enter', 13);
  await check('手机导航键盘打开且焦点进入关闭按钮', `document.querySelector('#sidebar').classList.contains('open') && document.activeElement.id === 'sidebar-close'`);
  await pressKey('Escape', 'Escape', 27);
  await check('Escape 关闭抽屉、恢复焦点并设置 inert', `!document.querySelector('#sidebar').classList.contains('open') && document.querySelector('#sidebar').inert && document.activeElement.id === 'mobile-menu'`);

  fixture.connectorStatus = { bound: false, version: 'test-connector', frpConnected: false, engineState: 'not_started' };
  fixture.pairError = true;
  await viewport(1440, 900);
  await goto('app/yunqiao-connector/');
  await waitFor(`document.querySelector('#pair-form')`);
  await shot('connector-pair-1440.png');
  await check('未绑定页只有接入材料与一键导入按钮', `!!document.querySelector('#pair-import') && !!document.querySelector('#pair-submit') && !document.querySelector('#pair-manager-url') && !document.querySelector('#pair-enrollment-id') && !document.querySelector('#pair-secret') && !document.querySelector('#main-content').innerText.includes('POST /api/pair')`);
  await setValue('#pair-import', `${base}\nenr_connector\ntest-connector-secret-not-a-real-credential`);
  await click('#pair-submit');
  await waitFor(`document.querySelector('#pair-error')?.innerText.includes('enrollment_expired')`);
  await check('connector pair 结构化错误可读', `document.querySelector('#pair-error').innerText.includes('HTTP 410') && document.querySelector('#pair-form')`);
  await check('connector 秘密未保存 localStorage', `Object.values(localStorage).every(value => !String(value).includes('test-connector-secret'))`);
  await setValue('#pair-import', 'http://192.168.1.2:37000\nenr_connector\ntest-connector-secret-not-a-real-credential');
  await click('#pair-submit');
  await waitFor(`document.querySelector('#pair-error')?.innerText.includes('enrollment_expired')`);
  await check('connector 非回环 HTTP 管理地址不再被拒绝', `!document.querySelector('#main-content').innerText.includes('必须使用 HTTPS')`);
  await setValue('#pair-import', '只有一行');
  await click('#pair-submit');
  await check('一键导入材料不完整时提示错误', `document.querySelector('#pair-form').innerText.includes('材料不完整')`);
  fixture.pairError = false;
  await setValue('#pair-import', 'http://import.test:37000\nenr_import\nimport-secret-0000000000000000000000000000000001');
  await click('#pair-submit');
  await waitFor(`document.querySelector('.manager-panel')`);
  await check('三行材料一键导入并绑定', `document.querySelector('.manager-panel').innerText.includes('http://import.test:37000')`);
  fixture.connectorStatus = { bound: false, version: 'test-connector', frpConnected: false, engineState: 'not_started' };
  await goto('app/yunqiao-connector/');
  await setValue('#pair-import', '{"manager_url":"http://json.test:37000","enrollment_id":"enr_json","secret":"json-secret-00000000000000000000000000000000002"}');
  await click('#pair-submit');
  await waitFor(`document.querySelector('.manager-panel')`);
  await check('JSON 材料一键导入并绑定', `document.querySelector('.manager-panel').innerText.includes('http://json.test:37000')`);
  await check('连接端只显示管理地址、公网映射与状态', `document.querySelector('.manager-panel').innerText.includes('http://json.test:37000') && document.querySelector('.tunnel-list').innerText.includes('只读测试通道') && document.querySelector('.tunnel-list').innerText.includes('127.0.0.1:8080') && document.querySelector('.tunnel-list').innerText.includes('http://read.test:37200') && !document.querySelector('#main-content').innerText.includes('dev_connector') && !document.querySelector('#main-content').innerText.includes('relay_connector')`);
  await check('连接端运行状态使用中文', `document.querySelector('.status-grid').innerText.includes('未启动') && !document.querySelector('.status-grid').innerText.includes('not_started')`);
  await check('连接端本地 API 经网关前缀调用', `(async () => { const r = await fetch('${base}/app/yunqiao-connector/api/status'); const j = await r.json(); return j.last_pair_path === '/app/yunqiao-connector/api/pair'; })()`);
  await check('连接端只读通道无通道编辑但允许管理中心编辑删除', `!document.querySelector('[data-action="new-tunnel"], [data-action="edit-tunnel"], [data-action="download-diagnostic"]') && document.querySelector('[data-action="unbind"]') && document.querySelector('[data-action="open-rebind"]')`);
  await shot('connector-bound-1440.png');
  fixture.rebindError = true;
  await click('[data-action="open-rebind"]');
  await setValue('#rebind-import', `${base}\nenr_new\ntest-rebind-secret-not-a-real-credential`);
  await click('#rebind-submit');
  await waitFor(`document.querySelector('#rebind-error')?.innerText.includes('rebind_conflict')`);
  await check('rebind 错误留在对话框且可读', `document.querySelector('#rebind-dialog').open && document.querySelector('#rebind-error').innerText.includes('HTTP 409')`);
  fixture.rebindError = false;
  await click('#rebind-submit');
  await waitFor(`!document.querySelector('#rebind-dialog').open && document.querySelector('.manager-panel').innerText.includes('${base}')`);
  await check('rebind 后重新 GET status 且秘密 DOM 清除', `!document.body.innerText.includes('test-rebind-secret') && document.querySelector('.manager-panel').innerText.includes('${base}')`);
  await click('#help-open');
  await check('帮助弹窗只保留部署命令与连接端说明', `document.querySelector('#rebind-dialog').open && document.querySelector('#deploy-command').innerText.includes('gitee.com/zhpjuyun/yunqiao/raw/main/scripts/install-manager.sh') && document.querySelector('#rebind-dialog').innerText.includes('连接端使用') && !document.querySelector('#rebind-dialog').innerText.includes('GitHub') && !document.querySelector('#rebind-dialog').innerText.includes('算法边界')`);
  const helpCopyValue = await evaluate(`document.querySelector('#rebind-dialog [data-action="copy"]').dataset.value`);
  results.push({ name: '帮助复制按钮包含完整 Gitee 安装命令', pass: helpCopyValue === 'curl -fsSL https://gitee.com/zhpjuyun/yunqiao/raw/main/scripts/install-manager.sh | sudo bash', value: helpCopyValue });
  await evaluate(`document.execCommand = (command) => { window.__copiedText = document.activeElement?.value || ''; return command === 'copy'; };`);
  await click('#rebind-dialog [data-action="copy"]');
  await waitFor(`document.querySelector('#rebind-dialog .dialog-toast-region .toast')`);
  await check('连接端复制提示位于当前弹窗上层', `document.querySelector('#rebind-dialog .dialog-toast-region .toast')?.innerText.includes('已复制部署命令') && !document.querySelector('#toast-region')?.innerText.includes('已复制部署命令')`);
  await shot('connector-help-1440.png');
  await click('#rebind-dialog [data-action="close-rebind"]');
  const connectorThemeBefore = await evaluate(`document.documentElement.dataset.theme || 'light'`);
  await click('#theme-toggle');
  await check('connector 主题切换生效', `document.documentElement.dataset.theme !== '${connectorThemeBefore}' && Object.keys(localStorage).every(key => key === 'yunqiao-theme')`);
  await click('#theme-toggle');
  for (const width of [768, 390]) {
    await viewport(width, width === 390 ? 844 : 1024);
    await check(`${width} connector 绑定状态无横向溢出`, `document.documentElement.scrollWidth <= innerWidth`);
  }
  await check('390 管理按钮等宽且保留间距', `(() => { const nodes=[...document.querySelectorAll('.manager-address .row-actions .button')]; const rects=nodes.map(n=>n.getBoundingClientRect()); const widths=rects.map(r=>r.width); const gaps=rects.slice(1).map((r,i)=>r.left-rects[i].right); return nodes.length===3 && Math.max(...widths)-Math.min(...widths)<1 && Math.min(...gaps)>=7; })()`);
  await check('390 管理按钮同高纯文字且水平垂直居中', `(() => { const nodes=[...document.querySelectorAll('.manager-address .manager-actions .button')]; const heights=nodes.map(n=>n.getBoundingClientRect().height); return nodes.every(n=>!n.querySelector('svg') && getComputedStyle(n).textAlign==='center' && getComputedStyle(n).alignItems==='center' && getComputedStyle(n).justifyContent==='center') && Math.max(...heights)-Math.min(...heights)<1; })()`);
  await check('390 状态区保持紧凑三列', `getComputedStyle(document.querySelector('.status-grid')).gridTemplateColumns.split(' ').length === 3`);
  await shot('connector-bound-390.png');
  const originalConnectorStatus = fixture.connectorStatus;
  const connectorConnectionCases = [
    { name: 'fixture 显式 unverified 覆盖 legacy true 且 engine running 仍显示未验证', state: 'unverified', legacy: true, engineState: 'running', expected: '未验证' },
    { name: 'fixture 未知 frpConnectionState 覆盖 legacy true 显示未验证', state: 'future_unknown_state', legacy: true, expected: '未验证' },
    { name: 'fixture 空 frpConnectionState 覆盖 legacy true 显示未验证', state: '', legacy: true, expected: '未验证' },
    { name: 'fixture 显式 connected 覆盖 legacy false 显示已连接', state: 'connected', legacy: false, expected: '已连接' },
    { name: 'fixture 显式 disconnected 覆盖 legacy true 显示未连接', state: 'disconnected', legacy: true, expected: '未连接' },
    { name: 'fixture frpConnectionState 缺失时 legacy true 显示已连接', legacy: true, expected: '已连接' },
    { name: 'fixture frpConnectionState 缺失时 legacy false 显示未连接', legacy: false, expected: '未连接' },
  ];
  for (const test of connectorConnectionCases) {
    fixture.connectorStatus = { ...originalConnectorStatus, frpConnected: test.legacy };
    if (Object.hasOwn(test, 'engineState')) fixture.connectorStatus.engineState = test.engineState;
    if (Object.hasOwn(test, 'state')) fixture.connectorStatus.frpConnectionState = test.state;
    else delete fixture.connectorStatus.frpConnectionState;
    await goto('app/yunqiao-connector/');
    await waitFor(`document.querySelector('.manager-panel') && [...document.querySelectorAll('.status-item dt')].some(dt => dt.textContent.trim() === 'frp 连接')`);
    await check(test.name, `(() => {
      const item = [...document.querySelectorAll('.status-item')].find(candidate => candidate.querySelector('dt')?.textContent.trim() === 'frp 连接');
      return item?.querySelector('dd')?.textContent.trim() === ${JSON.stringify(test.expected)};
    })()`);
  }
  fixture.connectorStatus = originalConnectorStatus;
  await goto('app/yunqiao-connector/');
  await waitFor(`document.querySelector('.manager-panel') && [...document.querySelectorAll('.status-item dt')].some(dt => dt.textContent.trim() === 'frp 连接')`);
  await evaluate(`window.confirm = () => true`);
  await click('[data-action="unbind"]');
  await waitFor(`document.querySelector('#pair-form')`);
  results.push({ name: '本地解绑调用真实 API 并回到配对页', pass: requests.some((item) => item.method === 'POST' && item.path === '/app/yunqiao-connector/api/unbind') && !fixture.connectorStatus.bound, value: requests.filter((item) => item.path.endsWith('/api/unbind')) });
  fixture.connectorStatus = { bound: false, version: 'test-connector', frpConnected: false, engineState: 'not_started' };
  await goto('app/yunqiao-connector/');
  await waitFor(`document.querySelector('#pair-form')`);
  await check('390 connector 未绑定表单无横向溢出', `document.documentElement.scrollWidth <= innerWidth`);
  await shot('connector-pair-390.png');

  await check('两套页面没有未捕获 JavaScript 异常', `true`);
  results[results.length - 1].value = cdp.exceptions;
  results[results.length - 1].pass = cdp.exceptions.length === 0;
  await cdp.send('Browser.close');
} catch (error) {
  fatalError = error;
  console.error('BROWSER_UI_FATAL', error.message);
} finally {
  if (chrome) {
    try { await stopProcess(chrome); } catch (error) { cleanupErrors.push(`Chrome 回收: ${error.message}`); }
  }
  if (serverStarted) {
    try { await closeServer(server); } catch (error) { cleanupErrors.push(`fixture 关闭: ${error.message}`); }
  }
  if (profile) {
    try { fs.rmSync(profile, { recursive: true, force: true }); } catch (error) { cleanupErrors.push(`Chrome profile 回收: ${error.message}`); }
  }
  if (chrome && chromePort) {
    try { await waitForPortFree(chromePort); portsReleased.chrome = true; }
    catch (error) { portsReleased.chrome = false; cleanupErrors.push(error.message); }
  }
  if (serverStarted && projectPort) {
    try { await waitForPortFree(projectPort); portsReleased.fixture = true; }
    catch (error) { portsReleased.fixture = false; cleanupErrors.push(error.message); }
  }
}

const failed = results.filter((item) => !item.pass);
const report = {
  ok: !fatalError && failed.length === 0 && cleanupErrors.length === 0,
  status: fatalError?.message.startsWith('not_run:') ? 'not_run' : ((!fatalError && failed.length === 0 && cleanupErrors.length === 0) ? 'pass' : 'fail'),
  fatalError: fatalError?.message || null,
  cleanupErrors,
  backend: 'Node fixture HTTP server only; formal Go backend and real frp were not integration-tested',
  projectPort,
  chromePort,
  chromeDebugAddress: chromePort ? `http://${TEST_HOST}:${chromePort}` : null,
  portsReleased,
  url: base,
  passed: results.length - failed.length,
  total: results.length,
  results,
  screenshots: evidenceDir,
};
const reportPath = path.join(cacheDir(projectRoot), 'browser-ui-results.json');
fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
console.log(JSON.stringify({ ...report, reportPath }, null, 2));
if (fatalError || failed.length || cleanupErrors.length) process.exitCode = 1;
