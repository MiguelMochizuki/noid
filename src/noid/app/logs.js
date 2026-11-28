// Logs: device statistics table with per-device actions.
import {
  ACTION_STATUS, approve, changes, confirmAction, esc, formatDate, getActions, getDevices, getEvents, getIncidents,
  INCIDENT_STATUS, PRIORITY, revert, tag, timeAgo, toast, parseDate,
} from './api.js';

const CRITICALITY = { high: 'Alta', medium: 'Média', low: 'Baixa', critical: 'Crítica' };
const CRIT_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const STATE_RANK = { alert: 3, contained: 2, normal: 1 };

const COLUMNS = [
  { key: 'name', label: 'Dispositivo' },
  { key: 'criticality', label: 'Criticidade' },
  { key: 'protected', label: 'Protegido' },
  { key: 'total', label: 'Incidentes', num: true },
  { key: 'open', label: 'Abertos', num: true },
  { key: 'containments', label: 'Contenções', num: true },
  { key: 'events', label: 'Alertas', num: true },
  { key: 'lastAlert', label: 'Último alerta' },
  { key: 'state', label: 'Estado' },
];

// Latest action per incident decides whether a containment is active.
function latestActions(actions) {
  const latest = new Map();
  for (const action of actions) {
    const prev = latest.get(action.incident_id);
    if (!prev || action.id > prev.id) latest.set(action.incident_id, action);
  }
  return latest;
}

const isActiveContainment = (action) => action?.kind === 'contain' && ['verified', 'applied', 'pending'].includes(action.status);

function buildRows(devices, incidents, actions, events) {
  const latest = latestActions(actions);
  // Events processed by the worker carry incident_id; replayed ones don't, so fall back to the
  // incident with the same source IP and segment.
  const incidentByOrigin = new Map();
  for (const inc of [...incidents].sort((a, b) => a.id - b.id)) incidentByOrigin.set(`${inc.src_ip}|${inc.segment}`, inc.id);
  const eventsByIncident = new Map();
  for (const event of events) {
    const id = event.incident_id ?? incidentByOrigin.get(`${event.src_ip}|${event.segment}`);
    if (id != null) eventsByIncident.set(id, (eventsByIncident.get(id) ?? 0) + 1);
  }
  const containsByIncident = new Map();
  for (const action of actions) {
    if (action.kind === 'contain' && ['verified', 'applied'].includes(action.status)) {
      containsByIncident.set(action.incident_id, (containsByIncident.get(action.incident_id) ?? 0) + 1);
    }
  }
  const stats = (list) => {
    const sorted = [...list].sort((a, b) => b.id - a.id);
    const lastIncident = sorted[0] ?? null;
    const active = sorted.map((inc) => ({ inc, action: latest.get(inc.id) })).find(({ action }) => isActiveContainment(action)) ?? null;
    const openCount = list.filter((inc) => inc.status === 'open').length;
    const lastAlertDate = list.map((inc) => inc.window_end || inc.opened_at).filter(Boolean).sort().at(-1) ?? null;
    let state = 'normal';
    if (active?.action.status === 'verified') state = 'contained';
    else if (openCount) state = 'alert';
    return {
      incidents: sorted,
      lastIncident,
      lastAction: lastIncident ? latest.get(lastIncident.id) ?? null : null,
      active,
      total: list.length,
      open: openCount,
      containments: list.reduce((sum, inc) => sum + (containsByIncident.get(inc.id) ?? 0), 0),
      events: list.reduce((sum, inc) => sum + (eventsByIncident.get(inc.id) ?? 0), 0),
      lastAlert: lastAlertDate,
      state,
    };
  };
  const byAsset = new Map();
  const orphans = [];
  for (const inc of incidents) {
    if (inc.asset_id == null) orphans.push(inc);
    else (byAsset.get(inc.asset_id) ?? byAsset.set(inc.asset_id, []).get(inc.asset_id)).push(inc);
  }
  const rows = devices.map((device) => ({ device, ...stats(byAsset.get(device.id) ?? []) }));
  return { rows, orphans: stats(orphans) };
}

function sortValue(row, key) {
  switch (key) {
    case 'name': return row.device.name.toLowerCase();
    case 'criticality': return CRIT_RANK[row.device.criticality] ?? 0;
    case 'protected': return row.device.protected ? 1 : 0;
    case 'lastAlert': return row.lastAlert ? parseDate(row.lastAlert).getTime() : 0;
    case 'state': return STATE_RANK[row.state];
    default: return row[key];
  }
}

function stateTag(state) {
  if (state === 'contained') return '<span class="tag tag-safe">Contido</span>';
  if (state === 'alert') return '<span class="tag tag-threat">Alerta</span>';
  return '<span class="tag tag-neutral">Normal</span>';
}

// Each menu item is either enabled or carries the reason it is disabled.
function menuItems(row) {
  const { lastIncident, lastAction, active, device } = row;
  const items = [
    { id: 'latest', label: 'Ver último incidente', reason: lastIncident ? null : 'Nenhum incidente registrado.' },
    { id: 'list', label: 'Ver incidentes', reason: row.total ? null : 'Nenhum incidente registrado.' },
  ];
  let containReason = null;
  if (!lastIncident) containReason = 'Nenhum incidente registrado.';
  else if (device?.protected) containReason = 'Ativo protegido: a política não permite contenção.';
  else if (active || isActiveContainment(lastAction)) containReason = 'Já existe uma contenção ativa.';
  else if (lastIncident.status !== 'open') containReason = 'O último incidente não está aberto.';
  else if (lastIncident.needs_review) containReason = `Identidade em revisão: ${lastIncident.review_reason || 'confira a máquina antes'}.`;
  items.push({ id: 'contain', label: 'Conter último incidente', danger: true, reason: containReason });
  items.push({ id: 'revert', label: 'Reverter contenção', reason: active ? null : 'Nenhuma contenção ativa.' });
  return items;
}

export function mount(root, shell) {
  const state = { sort: 'state', dir: 'desc', query: '', data: null, error: null };
  let openMenu = null;
  let timer = null;
  let busy = false;

  root.innerHTML = `
    <div class="view-head">
      <div>
        <h1>Logs</h1>
        <p>Estatísticas por dispositivo a partir dos incidentes, alertas e ações registrados pelo Noid.</p>
      </div>
      <label class="logs-search">
        <span class="visually-hidden">Buscar dispositivo</span>
        <input class="input" type="search" placeholder="Buscar por nome ou tipo" autocomplete="off">
      </label>
    </div>
    <div class="logs-body" aria-live="polite"></div>`;
  const body = root.querySelector('.logs-body');
  const search = root.querySelector('input[type="search"]');
  search.addEventListener('input', () => { state.query = search.value.trim().toLowerCase(); render(); });

  function render() {
    if (openMenu || document.querySelector('dialog[open]')) return;
    if (state.error && !state.data) {
      body.innerHTML = `<div class="error-box">Falha ao carregar os dispositivos. ${esc(state.error)}</div>`;
      return;
    }
    if (!state.data) { body.innerHTML = '<div class="empty">Carregando dispositivos…</div>'; return; }
    const { rows, orphans } = state.data;
    const filtered = rows.filter(({ device }) => !state.query
      || device.name.toLowerCase().includes(state.query)
      || (device.asset_type ?? '').toLowerCase().includes(state.query)
      || (device.hostname ?? '').toLowerCase().includes(state.query));
    const factor = state.dir === 'asc' ? 1 : -1;
    filtered.sort((a, b) => {
      const va = sortValue(a, state.sort), vb = sortValue(b, state.sort);
      if (va < vb) return -factor;
      if (va > vb) return factor;
      return a.device.name.localeCompare(b.device.name);
    });

    const head = COLUMNS.map((col) => {
      const sorted = state.sort === col.key;
      const aria = sorted ? (state.dir === 'asc' ? 'ascending' : 'descending') : 'none';
      return `<th scope="col" class="${col.num ? 'num' : ''}" aria-sort="${aria}">
        <button type="button" class="sort" data-sort="${col.key}">${col.label}<span class="sort-mark" aria-hidden="true">${sorted ? (state.dir === 'asc' ? '↑' : '↓') : ''}</span></button></th>`;
    }).join('') + '<th scope="col"><span class="visually-hidden">Ações</span></th>';

    const cell = (label, content, cls = '') => `<td class="${cls}" data-label="${label}">${content}</td>`;
    const bodyRows = filtered.map((row) => {
      const { device } = row;
      return `<tr data-id="${device.id}" class="${row.state === 'alert' ? 'is-alert' : ''}">
        <th scope="row" data-label="Dispositivo"><span class="device-name">${esc(device.name)}</span><small>${esc(device.asset_type)}${device.hostname ? ` · ${esc(device.hostname)}` : ''}</small></th>
        ${cell('Criticidade', esc(CRITICALITY[device.criticality] ?? device.criticality))}
        ${cell('Protegido', device.protected ? '<span class="tag tag-plain">Sim</span>' : '<span class="muted">Não</span>')}
        ${cell('Incidentes', row.total, 'num')}
        ${cell('Abertos', row.open ? `<span class="threat-num">${row.open}</span>` : '0', 'num')}
        ${cell('Contenções', row.containments, 'num')}
        ${cell('Alertas', row.events, 'num')}
        ${cell('Último alerta', row.lastAlert ? `<time datetime="${esc(row.lastAlert)}" title="${esc(formatDate(row.lastAlert))}">${timeAgo(row.lastAlert)}</time>` : '<span class="muted">–</span>', 'mono')}
        ${cell('Estado', stateTag(row.state))}
        <td class="actions-cell"><button type="button" class="button button-outline button-sm" data-menu="${device.id}" aria-haspopup="menu" aria-expanded="false">Ações</button></td>
      </tr>`;
    }).join('');

    const orphanLine = orphans.total ? `
      <div class="orphans">
        <span class="tag tag-threat">Sem máquina identificada</span>
        <span>${orphans.total} incidente${orphans.total > 1 ? 's' : ''} com origem sem identidade confirmada (${orphans.open} aberto${orphans.open === 1 ? '' : 's'}).</span>
        <button type="button" class="button button-quiet button-sm" data-orphans>Ver incidentes</button>
      </div>` : '';

    body.innerHTML = `
      ${state.error ? `<div class="error-box">Falha ao atualizar. ${esc(state.error)}</div>` : ''}
      <div class="table-wrap">
        <table class="data-table logs-table">
          <caption class="visually-hidden">Estatísticas por dispositivo</caption>
          <thead><tr>${head}</tr></thead>
          <tbody>${bodyRows || `<tr><td colspan="${COLUMNS.length + 1}" class="empty-cell">Nenhum dispositivo encontrado.</td></tr>`}</tbody>
        </table>
      </div>
      ${orphanLine}`;
  }

  function incidentListPanel(title, incidents) {
    shell.openPanel(title, (panelBody) => {
      panelBody.innerHTML = incidents.length ? `<ul class="incident-list">${incidents.map((inc) => `
        <li><button type="button" class="incident-row" data-incident="${inc.id}">
          <span class="incident-row-top"><span class="mono muted">#${inc.id}</span>${tag(inc.status, INCIDENT_STATUS)}${tag(inc.priority, PRIORITY)}</span>
          <strong>${esc(inc.signature)}</strong>
          <small class="muted">${esc(inc.src_ip)} · ${esc(inc.segment)} · ${esc(formatDate(inc.window_end || inc.opened_at))}</small>
        </button></li>`).join('')}</ul>` : '<div class="empty">Nenhum incidente.</div>';
      const onClick = (event) => {
        const button = event.target.closest('[data-incident]');
        if (button) shell.openIncident(Number(button.dataset.incident));
      };
      panelBody.addEventListener('click', onClick);
      return () => panelBody.removeEventListener('click', onClick);
    });
  }

  function closeMenu(focusTrigger = false) {
    if (!openMenu) return;
    const { menu, trigger } = openMenu;
    menu.remove();
    trigger.setAttribute('aria-expanded', 'false');
    openMenu = null;
    if (focusTrigger) trigger.focus();
  }

  function showMenu(trigger, row) {
    closeMenu();
    const items = menuItems(row);
    const menu = document.createElement('div');
    menu.className = 'row-menu';
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', `Ações para ${row.device.name}`);
    menu.innerHTML = items.map((item) => {
      const reasonId = `reason-${row.device.id}-${item.id}`;
      return `<button type="button" role="menuitem" data-action="${item.id}" class="${item.danger && !item.reason ? 'danger' : ''}"
        ${item.reason ? `aria-disabled="true" aria-describedby="${reasonId}" title="${esc(item.reason)}"` : ''}>
        <span>${item.label}</span>${item.reason ? `<small id="${reasonId}">${esc(item.reason)}</small>` : ''}</button>`;
    }).join('');
    document.body.append(menu);
    const rect = trigger.getBoundingClientRect();
    const width = menu.offsetWidth;
    const top = rect.bottom + 6 + menu.offsetHeight > innerHeight ? rect.top - menu.offsetHeight - 6 : rect.bottom + 6;
    menu.style.top = `${Math.max(8, top)}px`;
    menu.style.left = `${Math.max(8, Math.min(rect.right - width, innerWidth - width - 8))}px`;
    trigger.setAttribute('aria-expanded', 'true');
    openMenu = { menu, trigger, row };
    menu.querySelector('[role="menuitem"]')?.focus();

    menu.addEventListener('keydown', (event) => {
      const buttons = [...menu.querySelectorAll('[role="menuitem"]')];
      const index = buttons.indexOf(document.activeElement);
      if (event.key === 'ArrowDown') { event.preventDefault(); buttons[(index + 1) % buttons.length].focus(); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); buttons[(index - 1 + buttons.length) % buttons.length].focus(); }
      else if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); closeMenu(true); }
      else if (event.key === 'Tab') closeMenu();
    });
    menu.addEventListener('click', (event) => {
      const button = event.target.closest('[data-action]');
      if (!button || button.getAttribute('aria-disabled') === 'true') return;
      closeMenu();
      runAction(button.dataset.action, row);
    });
  }

  async function runAction(action, row) {
    const { device, lastIncident, active } = row;
    if (action === 'latest') return shell.openIncident(lastIncident.id);
    if (action === 'list') return incidentListPanel(`Incidentes de ${device.name}`, row.incidents);
    if (busy) return;
    if (action === 'contain') {
      const ok = await confirmAction({
        title: `Conter ${device.name}?`,
        body: `O Noid vai aplicar quarentena ao IP ${lastIncident.src_ip} no segmento ${lastIncident.segment} pelo incidente #${lastIncident.id}, por 30 minutos. A ação pode ser revertida.`,
        ok: 'Conter dispositivo',
        danger: true,
      });
      if (!ok) return;
      await write(async () => {
        const result = await approve(lastIncident.id);
        if (result.ok === false) throw new Error(result.detail || `Execução ${(ACTION_STATUS[result.status] ?? result.status).toLowerCase()}.`);
        return `Contenção do incidente #${lastIncident.id}: ${(ACTION_STATUS[result.status] ?? result.status).toLowerCase()}.`;
      });
    } else if (action === 'revert') {
      const ok = await confirmAction({
        title: `Reverter contenção de ${device.name}?`,
        body: `A quarentena do incidente #${active.inc.id} será removida e o dispositivo volta a se comunicar.`,
        ok: 'Reverter',
      });
      if (!ok) return;
      await write(async () => {
        const result = await revert(active.inc.id);
        return `Reversão do incidente #${active.inc.id}: ${(ACTION_STATUS[result.status] ?? result.status ?? 'solicitada').toLowerCase()}.`;
      });
    }
  }

  async function write(task) {
    busy = true;
    try {
      toast(await task());
      changes.emit();
    } catch (error) {
      toast(error.message, true);
    } finally {
      busy = false;
      await load();
    }
  }

  root.addEventListener('click', (event) => {
    const sortButton = event.target.closest('[data-sort]');
    if (sortButton) {
      const key = sortButton.dataset.sort;
      if (state.sort === key) state.dir = state.dir === 'asc' ? 'desc' : 'asc';
      else { state.sort = key; state.dir = key === 'name' ? 'asc' : 'desc'; }
      render();
      root.querySelector(`[data-sort="${key}"]`)?.focus();
      return;
    }
    const trigger = event.target.closest('[data-menu]');
    if (trigger) {
      event.stopPropagation();
      if (openMenu?.trigger === trigger) return closeMenu();
      const row = state.data.rows.find(({ device }) => device.id === Number(trigger.dataset.menu));
      if (row) showMenu(trigger, row);
      return;
    }
    if (event.target.closest('[data-orphans]')) {
      incidentListPanel('Incidentes sem máquina identificada', state.data.orphans.incidents);
    }
  });
  const outside = (event) => {
    if (openMenu && !openMenu.menu.contains(event.target) && event.target !== openMenu.trigger) closeMenu();
  };
  const onScroll = () => closeMenu();
  document.addEventListener('click', outside);
  addEventListener('resize', onScroll);
  root.closest('.view')?.addEventListener('scroll', onScroll);

  async function load() {
    try {
      const [devices, incidents, actions, events] = await Promise.all([getDevices(), getIncidents(), getActions(), getEvents()]);
      state.data = buildRows(devices, incidents, actions, events);
      state.error = null;
    } catch (error) {
      state.error = error.message;
    }
    render();
  }

  load();
  timer = setInterval(() => { if (!document.hidden && !busy) load(); }, 6000);
  const off = changes.on(() => { if (!busy) load(); });

  return () => {
    clearInterval(timer);
    off();
    closeMenu();
    document.removeEventListener('click', outside);
    removeEventListener('resize', onScroll);
  };
}
