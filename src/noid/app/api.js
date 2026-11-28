// API client, operator identity, labels and small UI helpers shared by every view.

let operatorToken = '';
let tokenPrompt = null;
try { sessionStorage.removeItem('noid.operator-token'); } catch { /* storage unavailable */ }

function requestOperatorToken(reason) {
  if (tokenPrompt) return tokenPrompt;
  const dialog = document.querySelector('#auth');
  const input = document.querySelector('#auth-token');
  const title = document.querySelector('#auth-title');
  title.textContent = reason || 'Conectar à API';
  input.value = '';
  dialog.returnValue = '';
  // Enter envia pelo primeiro botão de envio: "Agora não" é type=button para não cancelar.
  document.querySelector('#auth-cancel').onclick = () => dialog.close('cancel');
  dialog.showModal();

  const prompt = new Promise((resolve, reject) => {
    dialog.addEventListener('close', () => {
      const value = input.value.trim();
      input.value = '';
      if (dialog.returnValue !== 'connect' || !value) {
        reject(new Error('Autenticação cancelada.'));
        return;
      }
      operatorToken = value;
      resolve(value);
    }, { once: true });
  });
  tokenPrompt = prompt;
  prompt.then(
    () => { if (tokenPrompt === prompt) tokenPrompt = null; },
    () => { if (tokenPrompt === prompt) tokenPrompt = null; },
  );
  return prompt;
}

async function send(path, body, token) {
  const init = { cache: 'no-store', headers: {} };
  if (token) init.headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) {
    init.method = 'POST';
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  return fetch(path, init);
}

export async function api(path, body) {
  const initialToken = operatorToken;
  let token = initialToken;
  let response = await send(path, body, initialToken);
  if (response.status === 401 || response.status === 403) {
    if (operatorToken === initialToken) operatorToken = '';
    token = operatorToken || await requestOperatorToken(response.status === 403
      ? 'A credencial não tem papel de operador'
      : 'Conectar à API');
    response = await send(path, body, token);
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if ((response.status === 401 || response.status === 403) && operatorToken === token) operatorToken = '';
    const detail = typeof data.detail === 'string' ? data.detail : `API indisponível (${response.status})`;
    throw Object.assign(new Error(detail), { status: response.status, data });
  }
  return data;
}

// Read endpoints used across views.
export const getIncidents = (params = '') => api(`/api/incidents?limit=500${params}`);
export const getIncident = (id) => api(`/api/incidents/${id}`);
export const getInvestigation = (id) => api(`/api/incidents/${id}/investigation`);
export const getTimeline = (id) => api(`/api/incidents/${id}/timeline`);
export const getDevices = () => api('/api/devices');
export const getActions = (params = '') => api(`/api/actions?limit=1000${params}`);
export const getAudit = (params = '') => api(`/api/audit?limit=500${params}`);
export const getConnector = () => api('/api/connector/state');
export function approvalUnavailable(state) {
  if (!state) return 'Estado do conector indisponível.';
  if (state.containment_paused) return 'Contenção pausada.';
  if (state.simulated !== true) return 'A contenção nativa exige uma política configurada.';
  return '';
}
export const getEvents = (params = '') => api(`/api/events?limit=500${params}`);

// Write endpoints. The operator name is the author in lab mode.
export const approve = (id, ttl = 1800) => api(`/api/incidents/${id}/approve`, { operator: operator.get(), ttl_seconds: ttl });
export const revert = (id) => api(`/api/incidents/${id}/revert`, { operator: operator.get() });
export const resolve = (id, note) => api(`/api/incidents/${id}/resolve`, { operator: operator.get(), ...(note ? { note } : {}) });
export const triage = (id) => api(`/api/incidents/${id}/triage`, {});

const OPERATOR_KEY = 'noid.operator';
const listeners = new Set();
export const operator = {
  get() {
    try { return localStorage.getItem(OPERATOR_KEY) || 'operador'; } catch { return 'operador'; }
  },
  set(name) {
    try { localStorage.setItem(OPERATOR_KEY, name); } catch { /* storage blocked: keep default */ }
    listeners.forEach((fn) => fn(name));
  },
  onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); },
};

export const INCIDENT_STATUS = { open: 'Aberto', contained: 'Contido', resolved: 'Resolvido' };
export const ACTION_STATUS = {
  pending: 'Pendente', applied: 'Aplicada', verified: 'Verificada',
  reverting: 'Em reversão', reverted: 'Revertida',
  indeterminate: 'Indeterminada', blocked: 'Bloqueada', failed: 'Falhou',
};
export const PRIORITY = { high: 'Alta', medium: 'Média', low: 'Baixa' };
export const TRIAGE_STATUS = {
  pending: 'Triagem pendente', ok: 'Modelo respondeu',
  model_unavailable: 'Modelo indisponível', rules_only: 'Somente regras', failed: 'Resposta inválida',
};

// Orange = threat or failure, green = protection confirmed, neutral otherwise.
const TONES = {
  high: 'threat', blocked: 'threat', failed: 'threat', indeterminate: 'threat', open: 'threat',
  verified: 'safe', contained: 'safe', reverted: 'neutral', resolved: 'safe',
};
export const tone = (value) => TONES[value] ?? 'neutral';
export const tag = (value, labels, extra = '') =>
  `<span class="tag tag-${tone(value)} ${extra}">${esc(labels?.[value] ?? value ?? '')}</span>`;

export function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

// API dates are ISO 8601 in UTC without a zone suffix.
export function parseDate(value) {
  if (!value) return null;
  return new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(value) ? value : `${value}Z`);
}
export function formatDate(value) {
  const date = parseDate(value);
  return date ? date.toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : '–';
}
export function timeAgo(value) {
  const date = parseDate(value);
  if (!date) return '–';
  const s = Math.round((Date.now() - date.getTime()) / 1000);
  if (s < 60) return 'agora';
  if (s < 3600) return `há ${Math.round(s / 60)} min`;
  if (s < 86400) return `há ${Math.round(s / 3600)} h`;
  return `há ${Math.round(s / 86400)} d`;
}

export function parseTriage(incident) {
  if (!incident?.triage_json) return null;
  try { return JSON.parse(incident.triage_json); } catch { return null; }
}

let toastTimer;
export function toast(message, isError = false) {
  const node = document.querySelector('#toast');
  node.textContent = message;
  node.classList.toggle('error', isError);
  node.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove('show'), 3600);
}

// Resolves true when the operator confirms. Every network action goes through this.
export function confirmAction({ title, body, ok = 'Confirmar', danger = false }) {
  const dialog = document.querySelector('#confirm');
  dialog.querySelector('#confirm-title').textContent = title;
  dialog.querySelector('#confirm-body').textContent = body;
  const button = dialog.querySelector('#confirm-ok');
  button.textContent = ok;
  button.className = `button ${danger ? 'button-danger' : 'button-primary'}`;
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise((done) => dialog.addEventListener('close', () => done(dialog.returnValue === 'ok'), { once: true }));
}

// Small pub/sub so a write in one view refreshes the others.
const changeListeners = new Set();
export const changes = {
  emit() { changeListeners.forEach((fn) => fn()); },
  on(fn) { changeListeners.add(fn); return () => changeListeners.delete(fn); },
};
