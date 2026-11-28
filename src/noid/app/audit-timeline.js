import { changes, esc, getAudit, parseDate } from './api.js';
import { mount as mountDevices } from './logs.js';

const EVENTS = new Map([
  ['incident_opened', ['Incidente aberto', 'threat']],
  ['incident_contained', ['Contenção verificada', 'safe']],
  ['revert_requested', ['Reversão solicitada', 'neutral']],
  ['revert_retry_requested', ['Nova tentativa de reversão', 'neutral']],
  ['incident_reopened', ['Incidente reaberto', 'neutral']],
  ['incident_resolved', ['Incidente resolvido', 'safe']],
  ['evidence_attached', ['Evidência vinculada', 'neutral']],
  ['approved', ['Contenção aprovada', 'neutral']],
  ['approval_refused', ['Aprovação recusada', 'threat']],
  ['approval_deduplicated', ['Aprovação já registrada', 'neutral']],
  ['containment_paused', ['Contenção pausada', 'threat']],
  ['job_failed', ['Processamento falhou', 'threat']],
  ['reconcile', ['Estado reconciliado', 'neutral']],
  ['registered', ['Ação registrada', 'neutral']],
  ['applied', ['Contenção aplicada', 'neutral']],
  ['verified', ['Regra verificada', 'safe']],
  ['reverting', ['Reversão em andamento', 'neutral']],
  ['reverted', ['Reversão confirmada', 'safe']],
  ['failed', ['Ação falhou', 'threat']],
  ['timeout', ['Tempo limite da ação', 'threat']],
  ['indeterminate', ['Resultado indeterminado', 'threat']],
  ['blocked_expired', ['Bloqueada por expiração', 'threat']],
  ['blocked_identity', ['Bloqueada por identidade', 'threat']],
  ['blocked_protected', ['Ativo protegido', 'threat']],
  ['blocked_conflict', ['Bloqueada por conflito', 'threat']],
  ['applied_by_state_query', ['Regra encontrada no filtro', 'safe']],
  ['verify_pending', ['Verificação pendente', 'neutral']],
  ['retry_pending', ['Nova tentativa pendente', 'neutral']],
  ['expiry_registered', ['Expiração registrada', 'neutral']],
  ['remove_attempt', ['Remoção da regra tentada', 'neutral']],
  ['inventory_loaded', ['Inventário carregado', 'neutral']],
  ['dhcp_loaded', ['Registros DHCP carregados', 'neutral']],
  ['eve_loaded', ['Alertas carregados', 'neutral']],
]);

const ENTITIES = new Map([
  ['incident', 'Incidente'], ['action', 'Ação'], ['approval', 'Aprovação'],
  ['observation', 'Observação'], ['asset', 'Ativo'], ['system', 'Sistema'],
  ['inventory', 'Inventário'], ['dhcp', 'DHCP'], ['eve', 'Alertas EVE'],
]);
const shortDate = new Intl.DateTimeFormat('pt-BR', {dateStyle: 'short', timeStyle: 'medium'});
const fullDate = new Intl.DateTimeFormat('pt-BR', {
  dateStyle: 'long', timeStyle: 'long',
});

function eventLabel(row) {
  return EVENTS.get(row.event) ?? [row.event || 'Evento sem tipo', 'neutral'];
}

function targetLabel(row) {
  const entity = ENTITIES.get(row.entity) ?? row.entity ?? 'Alvo não informado';
  return row.entity_id != null && row.entity_id !== '-' ? `${entity} #${row.entity_id}` : entity;
}

function timestamp(row) {
  const date = typeof row.at === 'string' ? parseDate(row.at) : null;
  return date && Number.isFinite(date.getTime()) ? date : null;
}

function structuredDetail(detail) {
  if (detail && typeof detail === 'object') return detail;
  if (typeof detail !== 'string') return null;
  try {
    const parsed = JSON.parse(detail);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function reason(row) {
  const payload = structuredDetail(row.detail);
  if (payload) {
    return [payload.reason, payload.message, payload.summary]
      .find(value => typeof value === 'string' && value.trim()) ?? 'Dados disponíveis nos detalhes.';
  }
  return typeof row.detail === 'string' && row.detail.trim() ? row.detail : '';
}

function renderRow(row) {
  const [label, tone] = eventLabel(row);
  const date = timestamp(row);
  const detail = reason(row);
  return `<li><button type="button" class="audit-row" data-audit-id="${esc(row.id)}">
    <span class="tag tag-plain tag-${tone}">${esc(label)}</span>
    <span class="audit-summary">
      <strong>${esc(targetLabel(row))}</strong>
      <span>por ${esc(row.actor || 'ator não informado')}</span>
      ${detail ? `<span class="audit-reason">${esc(detail)}</span>` : ''}
    </span>
    ${date ? `<time class="mono audit-time" datetime="${date.toISOString()}">${esc(shortDate.format(date))}</time>`
           : '<span class="audit-time">Horário indisponível</span>'}
  </button></li>`;
}

function mountTimeline(root, shell) {
  root.innerHTML = `
    <label class="logs-search">
      <span class="visually-hidden">Buscar no histórico</span>
      <input class="input" type="search" placeholder="Buscar evento, ator ou alvo">
    </label>
    <p class="audit-load-status" role="status"></p>
    <div class="audit-results"></div>`;
  const search = root.querySelector('input');
  const status = root.querySelector('.audit-load-status');
  const results = root.querySelector('.audit-results');
  let rows = null;
  let shown = [];
  let active = true;
  let loading = false;
  let ownPanel = false;

  function render() {
    if (!rows) return;
    const query = search.value.trim().toLocaleLowerCase('pt-BR');
    shown = rows.filter(row => [eventLabel(row)[0], row.event, row.actor, targetLabel(row), reason(row)]
      .some(value => String(value ?? '').toLocaleLowerCase('pt-BR').includes(query)));
    results.innerHTML = shown.length
      ? `<ol class="audit-list" aria-label="Histórico de eventos">${shown.map(renderRow).join('')}</ol>`
      : `<p class="empty">${query ? 'Nenhum evento corresponde à busca.' : 'Nenhum evento de auditoria registrado.'}</p>`;
  }

  async function load() {
    if (loading) return;
    loading = true;
    if (!rows) status.textContent = 'Carregando eventos…';
    try {
      const events = await getAudit();
      if (!active) return;
      rows = [...events].sort((a, b) =>
        (timestamp(b)?.getTime() ?? -Infinity) - (timestamp(a)?.getTime() ?? -Infinity) ||
        Number(b.id) - Number(a.id));
      status.textContent = '';
      if (!ownPanel && !results.contains(document.activeElement)) render();
    } catch (error) {
      if (active) status.textContent = rows
        ? 'Falha na atualização. O último histórico disponível continua visível.'
        : `Falha ao carregar eventos. ${error.message}`;
    } finally {
      loading = false;
    }
  }

  function openDetails(row, trigger) {
    const [label, tone] = eventLabel(row);
    const date = timestamp(row);
    shell.openPanel(label, body => {
      ownPanel = true;
      body.innerHTML = `<div class="audit-detail">
        <span class="tag tag-plain tag-${tone}">${esc(label)}</span>
        <dl>
          <dt>Evento</dt><dd class="mono">${esc(row.event || 'Não informado')}</dd>
          <dt>Registro</dt><dd class="mono">${esc(row.id ?? 'Não informado')}</dd>
          <dt>Ator</dt><dd>${esc(row.actor || 'Não informado')}</dd>
          <dt>Alvo</dt><dd>${esc(targetLabel(row))}</dd>
          <dt>Horário</dt><dd>${date ? esc(fullDate.format(date)) : 'Não informado'}</dd>
          <dt>Detalhe</dt><dd>${esc(reason(row) || 'Sem detalhe adicional neste evento.')}</dd>
        </dl>
        <h3>Registro estruturado</h3>
        <pre class="mono" tabindex="0" aria-label="Registro de auditoria em JSON"></pre>
      </div>`;
      body.querySelector('pre').textContent = JSON.stringify(row, null, 2);
      document.querySelector('#panel-close')?.focus();
      return () => {
        ownPanel = false;
        if (active && trigger.isConnected) trigger.focus();
      };
    });
  }

  search.addEventListener('input', render);
  results.addEventListener('click', event => {
    const trigger = event.target.closest('[data-audit-id]');
    if (!trigger) return;
    const row = shown.find(item => String(item.id) === trigger.dataset.auditId);
    if (row) openDetails(row, trigger);
  });
  results.addEventListener('focusout', () => {
    queueMicrotask(() => {
      if (active && !ownPanel && !results.contains(document.activeElement)) render();
    });
  });
  load();
  const timer = setInterval(() => { if (!document.hidden) load(); }, 6000);
  const unsubscribe = changes.on(load);
  return () => {
    active = false;
    if (ownPanel) shell.closePanel();
    clearInterval(timer);
    unsubscribe();
  };
}

export function mount(root, shell) {
  root.innerHTML = `
    <div class="audit-view-head">
      <h1>Logs</h1>
      <div class="audit-views" role="group" aria-label="Visão de logs">
        <button type="button" data-log-view="timeline" aria-pressed="true">Linha do tempo</button>
        <button type="button" data-log-view="devices" aria-pressed="false">Por dispositivo</button>
      </div>
    </div>
    <div class="audit-view"></div>`;
  const content = root.querySelector('.audit-view');
  const switcher = root.querySelector('.audit-views');
  let mode = 'timeline';
  let cleanup = mountTimeline(content, shell);
  const selectView = event => {
    const button = event.target.closest('[data-log-view]');
    if (!button || button.dataset.logView === mode) return;
    cleanup();
    mode = button.dataset.logView;
    for (const option of switcher.querySelectorAll('button')) {
      option.setAttribute('aria-pressed', String(option === button));
    }
    content.replaceChildren();
    const section = document.createElement('div');
    content.append(section);
    cleanup = mode === 'timeline' ? mountTimeline(section, shell) : mountDevices(section, shell);
  };
  switcher.addEventListener('click', selectView);
  return () => {
    switcher.removeEventListener('click', selectView);
    cleanup();
  };
}
