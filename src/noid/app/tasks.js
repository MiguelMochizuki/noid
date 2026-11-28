// Tasks: kanban of incidents grouped by API state, with drag mapped to real actions
// (approve, revert, resolve) and live cursors showing what each agent is working on.
import {
  getIncidents, getActions, getDevices, getConnector, approvalUnavailable, approve, revert, resolve,
  ACTION_STATUS, PRIORITY, TRIAGE_STATUS, tag, esc, timeAgo, toast, confirmAction, changes,
} from './api.js';
import { AGENTS } from './agents-data.js';
import { enableCardDrag } from './kanban-drag.js';
import { icon } from './icons.js';

const COLUMNS = [
  { id: 'review', label: 'Revisão de identidade', note: 'A máquina ainda não foi confirmada. Contenção bloqueada.' },
  { id: 'open', label: 'Abertos', note: 'Aguardando decisão do operador.' },
  { id: 'containing', label: 'Em contenção', note: 'Ação em andamento no conector.' },
  { id: 'contained', label: 'Contidos', note: 'Quarentena aplicada e verificada.' },
  { id: 'closed', label: 'Encerrados', note: 'Incidentes resolvidos.' },
];
const ACTIVE = new Set(['pending', 'applied', 'reverting']);
const PRIORITY_RANK = { high: 0, medium: 1, low: 2 };

// Short problem type from the rule category ("ET MALWARE ..." -> "Malware").
const CATEGORY = {
  MALWARE: 'Malware', SCAN: 'Varredura', POLICY: 'Política', TOR: 'Tor', SCADA: 'SCADA',
  DNS: 'DNS', TROJAN: 'Trojan', EXPLOIT: 'Exploit', CNC: 'C2', DOS: 'DoS', WEB_SERVER: 'Web',
};
function problemType(signature = '') {
  const match = signature.match(/^ET\s+([A-Z_]+)/);
  if (match) return CATEGORY[match[1]] ?? match[1].charAt(0) + match[1].slice(1).toLowerCase().replace(/_/g, ' ');
  return signature.split(':')[0].slice(0, 28) || 'Alerta';
}

function columnFor(item) {
  const { incident, action } = item;
  if (incident.status === 'resolved') return 'closed';
  if (incident.needs_review) return 'review';
  if (action && ACTIVE.has(action.status)) return 'containing';
  if (incident.status === 'contained' || action?.status === 'verified') return 'contained';
  return 'open';
}

// true when the drop is allowed, otherwise the reason shown to the operator.
function dropRule(item, target) {
  const from = item.column;
  if (target === from) return true;
  if (from === 'closed') return 'Incidente encerrado.';
  if (target === 'closed') return true;
  if (from === 'review') return 'Confirme a identidade da máquina antes de conter.';
  if (target === 'review') return 'A revisão de identidade é definida pelo Noid.';
  if (from === 'open' && (target === 'contained' || target === 'containing')) {
    if (item.approvalUnavailable) return item.approvalUnavailable;
    if (item.asset?.protected) return 'Ativo protegido: a política recusa contenção.';
    return true;
  }
  if ((from === 'contained' || from === 'containing') && target === 'open') {
    if (item.action?.kind === 'contain' && ['verified', 'applied'].includes(item.action.status)) return true;
    return 'Não há contenção ativa para reverter.';
  }
  if (from === 'containing' && target === 'contained') return 'A verificação é feita pelo conector.';
  if (from === 'contained' && target === 'containing') return 'Já contido.';
  return 'Movimento não permitido.';
}

function cardHtml(item) {
  const { incident, action, asset } = item;
  const machine = asset
    ? `<strong>${esc(asset.name)}</strong> · <span class="mono">${esc(incident.src_ip)}</span>`
    : `<strong class="kb-unknown">Identidade a confirmar</strong> · <span class="mono">${esc(incident.src_ip)}</span>`;
  const actionTag = action ? tag(action.status, ACTION_STATUS) : '';
  const draggable = item.column === 'closed' ? '' : 'data-draggable';
  return `<article class="kb-card" data-id="${incident.id}" ${draggable} tabindex="0" role="button" aria-label="Incidente ${incident.id}: ${esc(incident.signature)}">
    <div class="kb-card-top">
      <span class="eyebrow">${esc(problemType(incident.signature))} · #${incident.id}</span>
      ${tag(incident.priority, PRIORITY, 'kb-priority')}
    </div>
    <h3>${esc(incident.signature)}</h3>
    <p class="kb-machine">${icon('device')}<span>${machine}</span></p>
    <div class="kb-card-foot">
      <span class="kb-meta mono">${esc(incident.segment)} · ${esc(timeAgo(incident.opened_at))}</span>
      ${actionTag}
    </div>
    <small class="kb-triage">${esc(TRIAGE_STATUS[incident.triage_status] ?? incident.triage_status ?? '')}</small>
  </article>`;
}

function boardHtml(items) {
  return COLUMNS.map((column) => {
    const group = items.filter((item) => item.column === column.id);
    return `<section class="kb-column" data-column="${column.id}" aria-labelledby="kb-${column.id}">
      <header class="kb-head">
        <h2 id="kb-${column.id}" class="kb-label">${column.label}</h2>
        <span class="kb-count">${group.length}</span>
        <span class="visually-hidden">${column.note}</span>
      </header>
      <p class="kb-hint" role="presentation"></p>
      <div class="kb-cards">${group.map(cardHtml).join('')}<p class="kb-empty">Nenhum incidente.</p></div>
    </section>`;
  }).join('');
}

// Which card each agent is working on, from real state. Returns [{agent, id|null}].
function agentTargets(items, tick) {
  const live = items.filter((item) => item.column !== 'closed');
  const pick = (list, offset = 0) => (list.length ? list[(tick + offset) % list.length].incident.id : null);
  const newest = [...live].sort((a, b) => String(b.incident.opened_at).localeCompare(String(a.incident.opened_at)));
  const triagePending = live.filter((item) => item.incident.status === 'open' && item.incident.triage_status === 'pending');
  const acting = live.filter((item) => item.column === 'containing');
  const contained = live.filter((item) => item.column === 'contained')
    .sort((a, b) => String(a.action?.expires_at ?? '').localeCompare(String(b.action?.expires_at ?? '')));
  const recentContained = [...contained].sort((a, b) => String(b.action?.updated_at ?? '').localeCompare(String(a.action?.updated_at ?? '')));
  const targets = {
    correlacao: newest.length ? newest[0].incident.id : null,
    investigacao: pick(triagePending, 0),
    triagem: pick(triagePending, Math.max(1, Math.floor(triagePending.length / 2))),
    contencao: acting.length ? pick(acting) : (recentContained[0]?.incident.id ?? null),
    expiracao: contained[0]?.incident.id ?? null,
  };
  return AGENTS.map((agent) => ({ agent, id: targets[agent.id] ?? null }));
}

function cursorHtml(agent) {
  return `<div class="kb-cursor" data-agent="${agent.id}" style="--agent:${agent.color}">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 3l7 17 2.5-7.5L21 10z"/></svg>
    <span>${esc(agent.name)}</span>
  </div>`;
}

export function mount(root, shell) {
  root.innerHTML = `
    <div class="view-head">
      <div>
        <p class="eyebrow">Tasks</p>
        <h1>Incidentes</h1>
        <p>Arraste um cartão para aprovar, reverter ou encerrar. Toda ação pede confirmação.</p>
      </div>
      <div class="kb-filters" role="search">
        <label class="visually-hidden" for="kb-search">Buscar incidente</label>
        <input id="kb-search" class="input" type="search" placeholder="Buscar por assinatura, IP ou máquina" autocomplete="off">
        <label class="visually-hidden" for="kb-priority">Prioridade</label>
        <select id="kb-priority" class="input">
          <option value="">Todas as prioridades</option>
          <option value="high">Alta</option>
          <option value="medium">Média</option>
          <option value="low">Baixa</option>
        </select>
      </div>
    </div>
    <div class="kb-wrap">
      <div class="kb-scroll"><div class="kb-board" aria-live="off"></div></div>
      <div class="kb-agents" aria-hidden="true">${AGENTS.map(cursorHtml).join('')}</div>
      <p class="visually-hidden kb-agent-summary"></p>
    </div>
    <p class="kb-error error-box" hidden></p>`;

  const wrap = root.querySelector('.kb-wrap');
  const board = root.querySelector('.kb-board');
  const layer = root.querySelector('.kb-agents');
  const summary = root.querySelector('.kb-agent-summary');
  const errorBox = root.querySelector('.kb-error');
  const search = root.querySelector('#kb-search');
  const priority = root.querySelector('#kb-priority');

  let items = [];
  let lastHtml = '';
  let busy = false;
  let dragging = false;
  let tick = 0;
  let stopped = false;
  let frame = 0;

  const byId = (id) => items.find((item) => String(item.incident.id) === String(id));

  function visibleItems() {
    const query = search.value.trim().toLowerCase();
    return items.filter((item) => {
      if (priority.value && item.incident.priority !== priority.value) return false;
      if (!query) return true;
      const haystack = `${item.incident.id} ${item.incident.signature} ${item.incident.src_ip} ${item.asset?.name ?? ''} ${item.incident.segment}`.toLowerCase();
      return haystack.includes(query);
    });
  }

  function blocked() {
    return dragging || busy || Boolean(document.querySelector('dialog[open]'));
  }

  function render(force = false) {
    if (!force && blocked()) return;
    const html = boardHtml(visibleItems());
    if (html !== lastHtml) {
      const scrolls = [...board.querySelectorAll('.kb-cards')].map((list) => list.scrollTop);
      board.innerHTML = html;
      board.querySelectorAll('.kb-cards').forEach((list, index) => { list.scrollTop = scrolls[index] ?? 0; });
      lastHtml = html;
    }
    placeCursors();
  }

  function placeCursors() {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      const base = wrap.getBoundingClientRect();
      const targets = agentTargets(items, tick);
      let parked = 0;
      const lines = [];
      targets.forEach(({ agent, id }, index) => {
        const cursor = layer.querySelector(`[data-agent="${agent.id}"]`);
        const card = id != null ? board.querySelector(`.kb-card[data-id="${id}"]`) : null;
        let x;
        let y;
        if (card) {
          const box = card.getBoundingClientRect();
          const list = card.closest('.kb-cards').getBoundingClientRect();
          // Spread cursors that share a card; keep them inside the visible part of the column.
          x = box.left - base.left + box.width * (0.55 + (index % 3) * 0.12);
          y = Math.min(Math.max(box.top, list.top), list.bottom - 30) - base.top + box.height * 0.42 + (index % 2) * 14;
          y = Math.min(y, list.bottom - base.top - 16);
          cursor.classList.remove('is-idle');
          lines.push(`${agent.name} no incidente ${id}`);
        } else {
          // Idle agents park in the bottom-right corner of the board.
          x = base.width - 150;
          y = base.height - 44 - parked * 28;
          parked += 1;
          cursor.classList.add('is-idle');
          lines.push(`${agent.name} sem tarefa`);
        }
        cursor.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
      });
      summary.textContent = `Agentes: ${lines.join('; ')}.`;
    });
  }

  async function load() {
    try {
      const [incidents, actions, devices, connector] = await Promise.all([
        getIncidents(), getActions(), getDevices(), getConnector().catch(() => null),
      ]);
      const approvalRestriction = approvalUnavailable(connector);
      const assets = new Map(devices.map((device) => [device.id, device]));
      const latest = new Map();
      for (const action of actions) {
        const previous = latest.get(action.incident_id);
        if (!previous || action.id > previous.id) latest.set(action.incident_id, action);
      }
      items = incidents.map((incident) => {
        const item = { incident, action: latest.get(incident.id) ?? null, asset: assets.get(incident.asset_id) ?? null, approvalUnavailable: approvalRestriction };
        item.column = columnFor(item);
        return item;
      }).sort((a, b) => (PRIORITY_RANK[a.incident.priority] ?? 3) - (PRIORITY_RANK[b.incident.priority] ?? 3) || b.incident.id - a.incident.id);
      errorBox.hidden = true;
      tick += 1;
      render();
    } catch (error) {
      errorBox.hidden = false;
      errorBox.textContent = `Falha ao atualizar o quadro. ${error.message}`;
    }
  }

  async function act(item, target) {
    const { incident } = item;
    const subject = `#${incident.id} ${incident.signature}`;
    const machine = item.asset ? `${item.asset.name} (${incident.src_ip})` : incident.src_ip;
    let request;
    if (target === 'closed') {
      const ok = await confirmAction({ title: 'Encerrar incidente?', body: `${subject} será marcado como resolvido.`, ok: 'Encerrar' });
      if (!ok) return;
      request = () => resolve(incident.id);
    } else if (target === 'open') {
      const ok = await confirmAction({ title: 'Reverter contenção?', body: `A quarentena de ${machine} será removida no conector.`, ok: 'Reverter', danger: true });
      if (!ok) return;
      request = () => revert(incident.id);
    } else {
      const ok = await confirmAction({ title: 'Aprovar contenção?', body: `${machine} entra em quarentena por 30 minutos no segmento ${incident.segment}. ${subject}.`, ok: 'Aprovar e conter', danger: true });
      if (!ok) return;
      request = () => approve(incident.id, 1800);
    }
    busy = true;
    try {
      const result = await request();
      if (result && result.ok === false) toast(`Ação ${ACTION_STATUS[result.status] ?? result.status}. ${result.detail ?? ''}`.trim(), true);
      else toast(target === 'closed' ? 'Incidente encerrado.' : target === 'open' ? 'Contenção revertida.' : 'Contenção aprovada.');
      changes.emit();
    } catch (error) {
      toast(error.message, true);
    } finally {
      busy = false;
    }
  }

  const drag = enableCardDrag(board, {
    canDrop: (id, target) => {
      const item = byId(id);
      return item ? dropRule(item, target) : 'Incidente não encontrado.';
    },
    onBlocked: (id, target) => {
      const item = byId(id);
      if (item) toast(dropRule(item, target), true);
    },
    onDrop: async (id, target) => {
      const item = byId(id);
      if (!item) return;
      const rule = dropRule(item, target);
      if (rule !== true) toast(rule, true);
      else await act(item, target);
      lastHtml = '';
      render(true);
      load();
    },
    onStateChange: (active) => { dragging = active; },
  });

  function openFrom(event) {
    const card = event.target.closest('.kb-card');
    if (card) shell.openIncident(Number(card.dataset.id));
  }
  board.addEventListener('click', openFrom);
  board.addEventListener('keydown', (event) => {
    if ((event.key === 'Enter' || event.key === ' ') && event.target.classList.contains('kb-card')) {
      event.preventDefault();
      openFrom(event);
    }
  });
  search.addEventListener('input', () => render(true));
  priority.addEventListener('change', () => render(true));

  const onScroll = () => placeCursors();
  wrap.addEventListener('scroll', onScroll, true);
  addEventListener('resize', onScroll);
  const off = changes.on(() => load());
  const timer = setInterval(() => { if (!document.hidden && !stopped) load(); }, 4000);
  load();

  return () => {
    stopped = true;
    clearInterval(timer);
    cancelAnimationFrame(frame);
    off();
    drag.destroy();
    wrap.removeEventListener('scroll', onScroll, true);
    removeEventListener('resize', onScroll);
  };
}
