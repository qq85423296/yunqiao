import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export const TEST_HOST = '127.0.0.1';
export const TEST_PORT_MIN = 37000;
export const TEST_PORT_MAX = 37999;

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export function cacheDir(root, ...parts) {
  const directory = path.join(root, '.cache', ...parts);
  fs.mkdirSync(directory, { recursive: true });
  return directory;
}

export function cacheTempDir(root, prefix) {
  return fs.mkdtempSync(path.join(cacheDir(root), `${prefix}-`));
}

export function portFree(port, host = TEST_HOST) {
  if (!Number.isInteger(port) || port < TEST_PORT_MIN || port > TEST_PORT_MAX) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    const probe = net.createServer();
    let settled = false;
    const done = (available) => {
      if (settled) return;
      settled = true;
      resolve(available);
    };
    probe.once('error', () => done(false));
    probe.listen({ port, host, exclusive: true }, () => probe.close(() => done(true)));
  });
}

export async function findAvailablePort({ exclude = [], host = TEST_HOST } = {}) {
  const excluded = new Set([...exclude].map(Number));
  for (let port = TEST_PORT_MIN; port <= TEST_PORT_MAX; port += 1) {
    if (!excluded.has(port) && await portFree(port, host)) return port;
  }
  throw new Error(`${TEST_PORT_MIN}–${TEST_PORT_MAX} 没有空闲端口`);
}

export async function waitForPortFree(port, { host = TEST_HOST, timeout = 5000 } = {}) {
  const started = Date.now();
  while (Date.now() - started <= timeout) {
    if (await portFree(port, host)) return;
    await sleep(50);
  }
  throw new Error(`端口未释放: ${host}:${port}`);
}

export function spawnTracked(command, args, options = {}) {
  const { label = path.basename(command), ...spawnOptions } = options;
  const child = spawn(command, args, spawnOptions);
  let markClosed;
  const tracker = {
    child,
    label,
    error: null,
    exit: null,
    closed: false,
    done: new Promise((resolve) => { markClosed = resolve; }),
  };
  // Always handle spawn errors: an unavailable browser/tool must not cause an
  // unhandled EventEmitter error or bypass the caller's cleanup path.
  child.once('error', (error) => { tracker.error = error; });
  child.once('exit', (code, signal) => { tracker.exit = { code, signal }; });
  child.once('close', (code, signal) => {
    if (!tracker.exit) tracker.exit = { code, signal };
    tracker.closed = true;
    markClosed(tracker.exit);
  });
  return tracker;
}

async function waitForClose(tracker, timeout) {
  if (tracker.closed) return true;
  let timer;
  const expired = new Promise((resolve) => {
    timer = setTimeout(() => resolve(false), timeout);
  });
  const closed = await Promise.race([tracker.done.then(() => true), expired]);
  clearTimeout(timer);
  return closed;
}

export async function stopProcess(tracker, { graceMs = 3000, killMs = 3000 } = {}) {
  if (!tracker || tracker.closed) return;
  try { tracker.child.kill('SIGTERM'); } catch {}
  if (await waitForClose(tracker, graceMs)) return;
  try { tracker.child.kill('SIGKILL'); } catch {}
  if (!await waitForClose(tracker, killMs)) {
    throw new Error(`子进程未退出: ${tracker.label} (pid ${tracker.child.pid || 'unknown'})`);
  }
}

export async function closeServer(server) {
  if (!server.listening) return;
  const closed = new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  // A browser can leave keep-alive sockets after its last response. Cleanup is
  // already tearing down the fixture, so do not let those sockets block close.
  server.closeAllConnections?.();
  await closed;
}
