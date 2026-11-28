import re
from pathlib import Path
from shutil import which
from subprocess import run

import pytest
from fastapi.testclient import TestClient

from noid.api import create_app


@pytest.fixture()
def client(replayed, monkeypatch):
    monkeypatch.delenv("NOID_ACCESS_JSON", raising=False)
    with TestClient(create_app(replayed)) as test_client:
        yield test_client


def test_operator_app_serves_shell_and_every_referenced_asset(client):
    page = client.get("/app")
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assets = re.findall(r'(?:href|src)="(/app/assets/[^"]+)"', page.text)
    assert assets
    for path in assets:
        assert client.get(path).status_code == 200, path


def test_operator_app_views_are_packaged(client):
    for name in ("app", "api", "home", "tasks", "agents", "logs", "audit-timeline", "incident", "agents-data", "icons", "brand"):
        assert client.get(f"/app/assets/{name}.js").status_code == 200, name
    font = client.get("/app/assets/fonts/manrope-latin.woff2")
    assert font.status_code == 200 and font.content[:4] == b"wOF2"


def test_operator_app_assets_are_revalidated(client):
    assert client.get("/app").headers["cache-control"] == "no-cache"
    assert client.get("/app/assets/app.js").headers["cache-control"] == "no-cache"


def test_audit_timeline_renders_and_keeps_selected_details_during_refresh():
    node = which("node")
    if node is None:
        pytest.skip("Node.js required to exercise the operator app JavaScript")
    app = Path(__file__).resolve().parents[1] / "src/noid/app"
    script = """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const app = process.argv[2];
const moduleUrl = source => 'data:text/javascript;base64,' + Buffer.from(source).toString('base64');
const asset = name => fs.readFileSync(path.join(app, name), 'utf8');
let events = [
  {id: 1, at: '2026-11-28T12:00:00', event: 'incident_opened', actor: 'Noid', entity: 'incident', entity_id: '8'},
  {id: 2, at: '2026-11-28T12:01:00', event: 'reverted', actor: '<operador>', entity: 'action',
    entity_id: '3', detail: '{"reason":"Regra removida"}'}
];
global.fetch = async url => {
  assert.equal(url, '/api/audit?limit=500');
  return {ok: true, json: async () => events};
};
let refresh;
global.setInterval = callback => { refresh = callback; return 1; };
global.clearInterval = () => {};
function element() {
  return {
    value: '', dataset: {}, handlers: {},
    addEventListener(event, callback) { this.handlers[event] = callback; },
    removeEventListener(event) { delete this.handlers[event]; },
    contains() { return false; }
  };
}
const search = element(), status = element(), results = element();
const content = {...element(), querySelector: selector =>
  ({input: search, '.audit-load-status': status, '.audit-results': results})[selector]};
const switcher = element();
const root = {querySelector: selector => selector === '.audit-view' ? content : switcher};
const close = {focus() { document.activeElement = close; }};
global.document = {activeElement: null, hidden: false, querySelector: () => close};
const payload = {};
let panelCleanup;
const side = {querySelector: () => payload};
const shell = {openPanel(title, render) {
  assert.equal(title, 'Reversão confirmada');
  panelCleanup = render(side);
}};
(async () => {
  const module = await import(moduleUrl(asset('audit-timeline.js')
    .replace('./api.js', moduleUrl(asset('api.js')))
    .replace('./logs.js', moduleUrl('export const mount = () => {};'))));
  const cleanup = module.mount(root, shell);
  await new Promise(setImmediate);
  assert.ok(results.innerHTML.indexOf('Reversão confirmada') < results.innerHTML.indexOf('Incidente aberto'));
  assert.match(results.innerHTML, /&lt;operador&gt;/);
  search.value = 'Reversão';
  search.handlers.input();
  assert.doesNotMatch(results.innerHTML, /Incidente aberto/);
  const trigger = {
    dataset: {auditId: '2'}, isConnected: true,
    focus() { document.activeElement = trigger; }
  };
  results.handlers.click({target: {closest: () => trigger}});
  assert.equal(document.activeElement, close);
  assert.match(side.innerHTML, /Regra removida/);
  assert.equal(JSON.parse(payload.textContent).actor, '<operador>');
  const rows = results.innerHTML;
  const selected = payload.textContent;
  events = [];
  await refresh();
  assert.equal(results.innerHTML, rows);
  assert.equal(payload.textContent, selected);
  panelCleanup();
  assert.equal(document.activeElement, trigger);
  cleanup();
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
    completed = run([node, "-", str(app)], input=script, text=True, capture_output=True, timeout=10)
    assert completed.returncode == 0, completed.stderr
