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
const profile = await mkdtemp(join(tmpdir(), 'noid-chromium-'));
const bridge = spawn('python3', [
  fileURLToPath(new URL('./nft-lab-loopback.py', import.meta.url)), container, incident,
], { stdio: ['ignore', 'pipe', 'inherit'] });
const browser = spawn(chromium, [
  '--headless', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--disable-background-networking', '--no-first-run', 'about:blank',
], { stdio: 'ignore' });

let socket;
let childFailure;
for (const child of [browser, bridge]) {
  child.on('error', error => { childFailure = error; });
  child.on('exit', code => { childFailure ??= new Error(`Lab child exited (${code})`); });
}

async function until(check, message) {
  for (let i = 0; i < 60; i++) {
    if (childFailure) throw childFailure;
    const result = await check();
    if (result) return result;
    await delay(100);
  }
  throw new Error(message);
}

async function stop(child) {
  if (child.pid && child.exitCode === null && child.signalCode === null) {
    const stopped = once(child, 'exit');
    child.kill();
    await Promise.race([stopped, delay(2000)]);
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await stopped;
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
  const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = reject;
  });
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
    const reply = await new Promise(resolve => {
      responses.set(id, resolve);
      socket.send(JSON.stringify({ id, method, params }));
    });
    assert.ok(!reply.error, method);
    return reply.result;
  }
  async function evaluate(expression) {
    const response = await command('Runtime.evaluate', { expression, returnByValue: true });
    assert.ok(!response.exceptionDetails, expression.includes(operator) ? 'Browser login failed' : expression);
    return response.result.value;
  }
  async function read(path) {
    const response = await fetch(base + path, { headers: { Authorization: `Bearer ${operator}` } });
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
} finally {
  socket?.close();
  await Promise.all([stop(browser), stop(bridge)]);
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
