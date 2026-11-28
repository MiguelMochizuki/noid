// Agents: the agents working inside Noid and their recent activity from the audit trail.
import { esc, formatDate, getAudit, getIncidents, parseDate, timeAgo } from './api.js';
import { AGENTS, agentForAudit } from './agents-data.js';

const EVENT_LABELS = {
  incident_opened: 'Abriu o incidente',
  evidence_attached: 'Anexou evidência ao incidente',
  event: 'Registrou alerta',
  flows_loaded: 'Carregou fluxos de rede',
  eve_loaded: 'Carregou alertas do sensor',
  dhcp_loaded: 'Carregou registros DHCP',
  inventory_loaded: 'Carregou o inventário',
  triage: 'Fez a triagem do incidente',
  incident_contained: 'Conteve o incidente',
  incident_reopened: 'Reabriu o incidente',
  reconcile: 'Reconciliou ações pendentes',
  containment_paused: 'Alterou a pausa de contenção',
  job_failed: 'Falhou ao processar alerta',
};
const ACTIVE_WINDOW_MS = 10 * 60 * 1000;

function eventLine(row) {
  const label = EVENT_LABELS[row.event] ?? row.event.replaceAll('_', ' ');
  const entity = row.entity === 'incident' && row.entity_id
    ? ` <button type="button" class="link-button mono" data-incident="${esc(row.entity_id)}">#${esc(row.entity_id)}</button>`
    : '';
  return `<li><span>${esc(label)}${entity}</span><time datetime="${esc(row.at)}" title="${esc(formatDate(row.at))}">${timeAgo(row.at)}</time></li>`;
}

export function mount(root, shell) {
  root.innerHTML = `
    <div class="view-head">
      <div>
        <h1>Agents</h1>
        <p>Os agentes que trabalham no Noid. A cor de cada um é a mesma do cursor dele em Tasks.</p>
      </div>
    </div>
    <div class="agents-body" aria-live="polite"><div class="empty">Carregando agentes…</div></div>`;
  const body = root.querySelector('.agents-body');
  let timer = null;

  function render(audit, incidents, error) {
    const byAgent = new Map(AGENTS.map((agent) => [agent.id, []]));
    for (const row of audit) {
      const agent = agentForAudit(row);
      if (agent) byAgent.get(agent.id).push(row);
    }
    const openCount = incidents.filter((inc) => inc.status === 'open').length;
    const reviewCount = incidents.filter((inc) => inc.status === 'open' && inc.needs_review).length;

    const cards = AGENTS.map((agent) => {
      const rows = byAgent.get(agent.id).sort((a, b) => (a.at < b.at ? 1 : -1));
      const last = rows[0];
      const active = last && Date.now() - parseDate(last.at).getTime() < ACTIVE_WINDOW_MS;
      let activity;
      if (agent.id === 'investigacao') {
        activity = `<p class="agent-note">Roda sob demanda quando um incidente é aberto no painel. ${openCount} incidente${openCount === 1 ? '' : 's'} aberto${openCount === 1 ? '' : 's'} para investigar${reviewCount ? `, ${reviewCount} com identidade em revisão` : ''}.</p>`;
      } else if (rows.length) {
        activity = `<ul class="agent-events">${rows.slice(0, 3).map(eventLine).join('')}</ul>`;
      } else {
        activity = '<p class="agent-note">Sem atividade registrada na auditoria recente.</p>';
      }
      const stats = agent.id === 'investigacao'
        ? `<div><dt>Abertos</dt><dd class="mono">${openCount}</dd></div><div><dt>Em revisão</dt><dd class="mono">${reviewCount}</dd></div>`
        : `<div><dt>Ações</dt><dd class="mono">${rows.length}</dd></div><div><dt>Última atividade</dt><dd class="mono">${last ? timeAgo(last.at) : '–'}</dd></div>`;
      return `<article class="agent-card" style="--agent: ${agent.color}" aria-labelledby="agent-${agent.id}">
        <header class="agent-head">
          <span class="agent-swatch" aria-hidden="true"></span>
          <h2 id="agent-${agent.id}">${esc(agent.name)}</h2>
          <span class="tag ${active ? 'tag-agent-active' : 'tag-neutral'}">${active ? 'Ativo' : 'Em espera'}</span>
        </header>
        <p class="agent-desc">${esc(agent.description)}</p>
        <dl class="agent-stats">${stats}</dl>
        ${activity}
      </article>`;
    }).join('');
    body.innerHTML = `${error ? `<div class="error-box">Falha ao atualizar. ${esc(error)}</div>` : ''}<div class="agent-grid">${cards}</div>
      <p class="agents-foot muted">Atividade dos últimos ${audit.length} registros da auditoria.</p>`;
  }

  let lastData = null;
  async function load() {
    try {
      const [audit, incidents] = await Promise.all([getAudit(), getIncidents()]);
      lastData = { audit, incidents };
      render(audit, incidents, null);
    } catch (error) {
      if (lastData) render(lastData.audit, lastData.incidents, error.message);
      else body.innerHTML = `<div class="error-box">Falha ao carregar a atividade dos agentes. ${esc(error.message)}</div>`;
    }
  }

  const onClick = (event) => {
    const button = event.target.closest('[data-incident]');
    if (button) shell.openIncident(Number(button.dataset.incident));
  };
  root.addEventListener('click', onClick);
  load();
  timer = setInterval(() => { if (!document.hidden) load(); }, 10000);
  return () => {
    clearInterval(timer);
    root.removeEventListener('click', onClick);
  };
}
