import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const [container, incident, chromium] = process.argv.slice(2);
const operator = 'test-operator-token-for-qa';
const shutdown = new AbortController();
let interrupted;
function interrupt(status) {
  interrupted ??= status;
  shutdown.abort(new Error('Chromium lab interrupted'));
}
const onInterrupt = () => interrupt(130);
const onTerminate = () => interrupt(143);
process.on('SIGINT', onInterrupt);
process.on('SIGTERM', onTerminate);
const profile = await mkdtemp(join(tmpdir(), 'noid-chromium-'));
const bridge = spawn('python3', [
  fileURLToPath(new URL('./nft-lab-loopback.py', import.meta.url)), container, incident,
], { stdio: ['ignore', 'pipe', 'inherit'] });
const browser = spawn(chromium, [
  '--headless', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--disable-background-networking', '--no-first-run', 'about:blank',
], { stdio: 'ignore' });

let socket;
for (const child of [browser, bridge]) {
  child.on('error', error => shutdown.abort(error));
  child.on('exit', (code, signal) => shutdown.abort(new Error(`Lab child exited (${code ?? signal})`)));
}

async function until(check, message) {
  for (let i = 0; i < 60; i++) {
    shutdown.signal.throwIfAborted();
    const result = await check();
    if (result) return result;
    await delay(100, undefined, { signal: shutdown.signal });
  }
  throw new Error(message);
}

function ioSignal() {
  return AbortSignal.any([shutdown.signal, AbortSignal.timeout(12_000)]);
}

function waitForIO(start) {
  const signal = ioSignal();
  let aborted;
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    aborted = () => reject(signal.reason);
    signal.addEventListener('abort', aborted, { once: true });
    start(resolve);
  }).finally(() => {
    if (aborted) signal.removeEventListener('abort', aborted);
  });
}

async function stop(child) {
  if (child.pid && child.exitCode === null && child.signalCode === null) {
    const stopped = once(child, 'exit');
    child.kill();
    await Promise.race([stopped, delay(2000)]);
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await Promise.race([stopped, delay(2000)]);
      if (child.exitCode === null && child.signalCode === null) {
        throw new Error(`Failed to stop lab child ${child.pid}`);
      }
    }
  }
}

try {
  let hostPort = '';
  bridge.stdout.on('data', chunk => { hostPort += chunk.toString(); });
  await until(() => hostPort.includes('\n'), 'Loopback bridge did not start');
  const base = `http://127.0.0.1:${hostPort.trim()}`;
  const port = await until(async () => {
    try {
      return (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0];
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      return null;
    }
  }, 'Chromium debugging endpoint did not start');
  const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`, { signal: ioSignal() })).json();
  socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
  socket.onerror = () => shutdown.abort(new Error('Chromium DevTools WebSocket failed'));
  socket.onclose = () => shutdown.abort(new Error('Chromium DevTools WebSocket closed'));
  await waitForIO(resolve => { socket.onopen = resolve; });
  const responses = new Map();
  let next = 0;
  socket.onmessage = ({ data }) => {
    const reply = JSON.parse(data);
    if (responses.has(reply.id)) {
      responses.get(reply.id)(reply);
      responses.delete(reply.id);
    }
  };
  async function command(method, params) {
    const id = ++next;
    let reply;
    try {
      reply = await waitForIO(resolve => {
        responses.set(id, resolve);
        socket.send(JSON.stringify({ id, method, params }));
      });
    } finally {
      responses.delete(id);
    }
    assert.ok(!reply.error, method);
    return reply.result;
  }
  async function evaluate(expression) {
    const response = await command('Runtime.evaluate', { expression, returnByValue: true });
    assert.ok(!response.exceptionDetails, expression.includes(operator) ? 'Browser login failed' : expression);
    return response.result.value;
  }
  async function read(path) {
    const response = await fetch(base + path, {
      headers: { Authorization: `Bearer ${operator}` }, signal: ioSignal(),
    });
    assert.equal(response.status, 200, path);
    return response.json();
  }

  await command('Page.navigate', { url: base + '/' });
  await until(() => evaluate("!!document.querySelector('input[name=token]')"), 'Login did not render');
  await evaluate(`(() => {
    const input = document.querySelector('input[name=token]');
    input.value = ${JSON.stringify(operator)};
    input.form.requestSubmit();
    return true;
  })()`);

  const selector = JSON.stringify(`form[action="/incidents/${incident}/revert"] button`);
  await until(() => evaluate(`!!document.querySelector(${selector})`), 'Reversal button did not render');
  await evaluate(`document.querySelector(${selector}).click(); true`);
  const detail = await until(async () => {
    const detail = await read(`/api/incidents/${incident}`);
    return detail.actions.some(action => action.reverts_action_id && action.status === 'reverted') && detail;
  }, 'Browser reversal did not complete');
  const reversal = detail.actions.find(action => action.reverts_action_id);
  assert.equal(detail.incident.status, 'open');
  assert.equal(detail.actions.find(action => action.id === reversal.reverts_action_id).status, 'reverted');
  const state = await read('/api/connector/state');
  assert.equal(state.simulated, false);
  assert.deepEqual(state.state, []);
  const audit = await read('/api/audit');
  assert.ok(audit.some(row => row.actor === 'operator-01' && row.event === 'revert_requested'
    && String(row.entity_id) === incident));
  console.log(`Chromium click: operator-01 reverted containment through action ${reversal.id} and reopened incident ${incident}.`);
} catch (error) {
  if (!interrupted) throw error;
} finally {
  try {
    socket?.close();
    const stopped = await Promise.allSettled([stop(browser), stop(bridge)]);
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    for (const item of stopped) {
      if (item.status === 'rejected') throw item.reason;
    }
  } finally {
    process.off('SIGINT', onInterrupt);
    process.off('SIGTERM', onTerminate);
    if (interrupted) process.exitCode = interrupted;
  }
}
