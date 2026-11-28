// Incident detail panel, shared by every view. The first fold answers: which machine,
// why the agent acted or stopped, what it recommends, what was executed and what the
// operator can do next. Evidence and the unified timeline sit below.
import {
  getIncident, getInvestigation, getTimeline, getConnector, approvalUnavailable, approve, revert, resolve, triage, parseTriage,
  INCIDENT_STATUS, ACTION_STATUS, PRIORITY, TRIAGE_STATUS, tag, esc, formatDate, toast, confirmAction, changes,
} from './api.js';

const ACTIVE = new Set(['pending', 'applied', 'reverting']);
const BAD = new Set(['failed', 'blocked', 'indeterminate']);
const RECOMMENDATION = { contain: 'Conter', investigate: 'Investigar', observe: 'Observar', monitor: 'Monitorar', dismiss: 'Descartar' };
const KIND = { contain: 'Contenção', revert: 'Reversão' };
const CRITICALITY = { high: 'Alta', medium: 'Média', low: 'Baixa', critical: 'Crítica' };
const EVENT = {
  incident_opened: 'Incidente aberto', evidence_attached: 'Evidência anexada', approved: 'Aprovado',
  approval_refused: 'Aprovação recusada', registered: 'Ação registrada', applied: 'Regra aplicada',
  verified: 'Regra verificada', reverting: 'Reversão iniciada', reverted: 'Revertida', failed: 'Falhou',
  blocked: 'Bloqueada', indeterminate: 'Indeterminada', incident_contained: 'Incidente contido',
  incident_reopened: 'Incidente reaberto', triage: 'Triagem', resolved: 'Encerrado', incident_resolved: 'Encerrado',
  revert_requested: 'Reversão pedida', reconcile: 'Reconciliação', expired: 'Expirada',
};
const TTL = [[1800, '30 min'], [3600, '1 h'], [14400, '4 h']];

const eventLabel = (name) => EVENT[name] ?? String(name ?? '').replace(/_/g, ' ');

function fact(label, value) {
  return `<div><dt>${label}</dt><dd>${value}</dd></div>`;
}

function machineSection(incident, asset) {
  if (!asset) {
    return `<section class="inc-section">
      <h3>Máquina</h3>
      <p class="inc-unknown">Identidade a confirmar</p>
      <dl class="inc-facts">${fact('IP', `<span class="mono">${esc(incident.src_ip)}</span>`)}${fact('Segmento', `<span class="mono">${esc(incident.segment)}</span>`)}</dl>
    </section>`;
  }
  return `<section class="inc-section">
    <h3>Máquina</h3>
    <p class="inc-machine"><strong>${esc(asset.name)}</strong> <span class="muted">${esc(asset.asset_type)}</span>
      ${asset.protected ? '<span class="tag tag-threat">Ativo protegido</span>' : ''}</p>
    <dl class="inc-facts">
      ${fact('IP', `<span class="mono">${esc(incident.src_ip)}</span>`)}
      ${fact('Segmento', `<span class="mono">${esc(incident.segment)}</span>`)}
      ${fact('Criticidade', esc(CRITICALITY[asset.criticality] ?? asset.criticality))}
      ${asset.hostname ? fact('Hostname', `<span class="mono">${esc(asset.hostname)}</span>`) : ''}
      ${asset.mac ? fact('MAC', `<span class="mono">${esc(asset.mac)}</span>`) : ''}
    </dl>
  </section>`;
}

function recommendationSection(investigation) {
  if (!investigation) {
    return '<section class="inc-section"><h3>Recomendação do agente</h3><p class="muted">Sem dossiê de investigação para este incidente.</p></section>';
  }
  const rec = investigation.recommendation;
  const toneClass = rec === 'contain' ? 'tag-threat' : 'tag-neutral';
  const findings = (investigation.findings ?? []).map((item) => `<li>${esc(item)}</li>`).join('');
  return `<section class="inc-section">
    <h3>Recomendação do agente <span class="tag ${toneClass}">${esc(RECOMMENDATION[rec] ?? rec)}</span></h3>
    <p>${esc(investigation.justification)}</p>
    ${findings ? `<ul class="inc-findings">${findings}</ul>` : ''}
  </section>`;
}

function triageSection(incident) {
  const parsed = parseTriage(incident);
  const label = TRIAGE_STATUS[incident.triage_status] ?? incident.triage_status;
  if (!parsed) return `<p class="inc-triage"><span class="eyebrow">Triagem</span> ${esc(label)}</p>`;
  const lines = ['resumo', 'summary', 'motivo', 'reason', 'recomendacao', 'recommendation']
    .filter((key) => parsed[key]).map((key) => `<p>${esc(typeof parsed[key] === 'string' ? parsed[key] : JSON.stringify(parsed[key]))}</p>`).join('');
  return `<section class="inc-section"><h3>Triagem do modelo <span class="tag tag-neutral">${esc(label)}</span></h3>${lines || `<pre class="inc-pre">${esc(JSON.stringify(parsed, null, 2))}</pre>`}</section>`;
}

function actionsSection(actions) {
  if (!actions.length) return '<section class="inc-section"><h3>O que foi executado</h3><p class="muted">Nenhuma ação executada.</p></section>';
  const rows = [...actions].reverse().map((action) => `<li class="inc-action ${BAD.has(action.status) ? 'is-bad' : ''}">
    <div class="inc-action-head"><strong>${esc(KIND[action.kind] ?? action.kind)} #${action.id}</strong>${tag(action.status, ACTION_STATUS)}</div>
    <small class="muted mono">${esc(formatDate(action.created_at))}${action.expires_at && action.kind === 'contain' ? ` · expira ${esc(formatDate(action.expires_at))}` : ''}${action.attempts ? ` · ${action.attempts} tentativa(s)` : ''}</small>
    ${action.status === 'indeterminate' ? '<p class="inc-warn">Estado indeterminado: o conector não confirmou a regra. Não trate como contido.</p>' : ''}
    ${action.last_error ? `<p class="inc-warn">${esc(action.last_error)}</p>` : ''}
  </li>`).join('');
  return `<section class="inc-section"><h3>O que foi executado</h3><ul class="inc-actions">${rows}</ul></section>`;
}

function controls(incident, latest, asset, connector) {
  if (incident.status === 'resolved') return '<p class="muted inc-controls-note">Incidente encerrado.</p>';
  const active = latest && (ACTIVE.has(latest.status) || latest.status === 'verified');
  const canApprove = !approvalUnavailable(connector) && !asset?.protected && !incident.needs_review && incident.status === 'open' && !active;
  const canRevert = latest?.kind === 'contain' && ['verified', 'applied'].includes(latest.status);
  return `<div class="inc-controls">
    ${canApprove ? `<div class="inc-approve">
      <label class="visually-hidden" for="inc-ttl">Duração da quarentena</label>
      <select id="inc-ttl" class="input">${TTL.map(([value, label]) => `<option value="${value}">${label}</option>`).join('')}</select>
      <button class="button button-danger" data-act="approve" type="button">Aprovar contenção</button>
    </div>` : ''}
    ${canRevert ? '<button class="button button-outline" data-act="revert" type="button">Reverter</button>' : ''}
    <button class="button button-quiet" data-act="triage" type="button">Rodar triagem</button>
    <details class="inc-resolve">
      <summary class="button button-quiet">Encerrar</summary>
      <div class="inc-resolve-body">
        <label class="field"><span>Nota (opcional)</span><input id="inc-note" maxlength="500" placeholder="Ex.: falso positivo confirmado"></label>
        <button class="button button-outline" data-act="resolve" type="button">Encerrar incidente</button>
      </div>
    </details>
  </div>`;
}

function evidenceSection(evidence) {
  if (!evidence.length) return '';
  const rows = evidence.map((item) => `<li>
    <span class="mono muted">${esc(formatDate(item.observed_at))}</span>
    <span class="mono">${esc(item.src_ip)} → ${esc(item.dest_ip)}${item.dest_port ? `:${esc(item.dest_port)}` : ''} ${esc(item.proto ?? '')}</span>
    <span class="muted">${esc(item.signature)}</span>
  </li>`).join('');
  return `<section class="inc-section"><h3>Evidências <span class="inc-count">${evidence.length}</span></h3><ul class="inc-evidence">${rows}</ul></section>`;
}

function timelineSection(timeline) {
  if (!timeline?.length) return '';
  const rows = timeline.map((entry) => `<li>
    <span class="mono muted">${esc(formatDate(entry.at))}</span>
    <span><strong>${esc(eventLabel(entry.event))}</strong>${entry.actor ? ` <span class="muted">· ${esc(entry.actor)}</span>` : ''}${entry.detail ? `<br><small class="muted">${esc(entry.detail)}</small>` : ''}</span>
  </li>`).join('');
  return `<section class="inc-section"><h3>Linha do tempo</h3><ol class="inc-timeline">${rows}</ol></section>`;
}

function render(detail, investigation, timeline, connector) {
  const { incident, asset, evidence = [], actions = [] } = detail;
  const latest = actions.at(-1) ?? null;
  return `
    <div class="inc-top">
      <div class="inc-tags">${tag(incident.priority, PRIORITY)}${tag(incident.status, INCIDENT_STATUS)}${latest ? tag(latest.status, ACTION_STATUS) : ''}</div>
      <h3 class="inc-title">${esc(incident.signature)}</h3>
      <p class="muted mono inc-when">Aberto em ${esc(formatDate(incident.opened_at))}</p>
    </div>
    ${incident.needs_review ? `<div class="inc-review" role="note"><strong>Revisão de identidade necessária</strong><p>${esc(incident.review_reason)}</p><small>A contenção fica bloqueada até a máquina ser confirmada.</small></div>` : ''}
    ${controls(incident, latest, asset, connector)}
    ${machineSection(incident, asset)}
    <section class="inc-section"><h3>Por que</h3><p>${esc(incident.reason)}</p></section>
    ${recommendationSection(investigation)}
    ${triageSection(incident)}
    ${actionsSection(actions)}
    ${evidenceSection(evidence)}
    ${timelineSection(timeline)}`;
}

export function openIncidentPanel(id, shell) {
  shell.openPanel(`Incidente #${id}`, (body) => {
    let request = 0;
    let busy = false;
    let current = null;

    async function load() {
      const n = ++request;
      try {
        const [detail, investigation, timeline, connector] = await Promise.all([
          getIncident(id),
          getInvestigation(id).catch((error) => (error.status === 404 ? null : Promise.reject(error))),
          getTimeline(id).catch(() => []),
          getConnector().catch(() => null),
        ]);
        if (n !== request) return;
        if (detail.error || !detail.incident) {
          body.innerHTML = `<div class="error-box">${esc(detail.error ?? 'Incidente inexistente.')}</div>`;
          return;
        }
        current = detail;
        // Keep an open "Encerrar" form and its note across refreshes.
        const resolveOpen = body.querySelector('.inc-resolve')?.open;
        const note = body.querySelector('#inc-note')?.value ?? '';
        const ttl = body.querySelector('#inc-ttl')?.value;
        const scroll = body.scrollTop;
        body.innerHTML = render(detail, investigation, timeline, connector);
        if (resolveOpen) body.querySelector('.inc-resolve')?.setAttribute('open', '');
        if (body.querySelector('#inc-note')) body.querySelector('#inc-note').value = note;
        if (ttl && body.querySelector('#inc-ttl')) body.querySelector('#inc-ttl').value = ttl;
        body.scrollTop = scroll;
      } catch (error) {
        if (n === request) body.innerHTML = `<div class="error-box">Não foi possível carregar o incidente. ${esc(error.message)}</div>`;
      }
    }

    async function run(kind, button) {
      if (busy || !current) return;
      const { incident, asset } = current;
      const machine = asset ? `${asset.name} (${incident.src_ip})` : incident.src_ip;
      let ok;
      let call;
      let done;
      if (kind === 'approve') {
        const ttl = Number(body.querySelector('#inc-ttl')?.value ?? 1800);
        const label = TTL.find(([value]) => value === ttl)?.[1] ?? `${ttl}s`;
        ok = await confirmAction({ title: 'Aprovar contenção?', body: `${machine} entra em quarentena por ${label} no segmento ${incident.segment}.`, ok: 'Aprovar e conter', danger: true });
        call = () => approve(id, ttl);
        done = 'Contenção aprovada.';
      } else if (kind === 'revert') {
        ok = await confirmAction({ title: 'Reverter contenção?', body: `A quarentena de ${machine} será removida no conector.`, ok: 'Reverter', danger: true });
        call = () => revert(id);
        done = 'Contenção revertida.';
      } else if (kind === 'resolve') {
        const note = body.querySelector('#inc-note')?.value.trim();
        ok = await confirmAction({ title: 'Encerrar incidente?', body: `#${id} será marcado como resolvido.${note ? ` Nota: ${note}` : ''}`, ok: 'Encerrar' });
        call = () => resolve(id, note);
        done = 'Incidente encerrado.';
      } else {
        ok = await confirmAction({ title: 'Rodar triagem?', body: 'O modelo local analisa o dossiê. Sem modelo configurado, vale só a triagem por regras.', ok: 'Rodar triagem' });
        call = () => triage(id);
        done = null;
      }
      if (!ok) return;
      busy = true;
      button.disabled = true;
      try {
        const result = await call();
        if (kind === 'triage') toast(`Triagem: ${TRIAGE_STATUS[result.status] ?? result.status}${result.error ? `. ${result.error}` : ''}`, result.status === 'failed');
        else if (result && result.ok === false) toast(`Ação ${ACTION_STATUS[result.status] ?? result.status}. ${result.detail ?? ''}`.trim(), true);
        else toast(done);
        changes.emit();
      } catch (error) {
        toast(error.message, true);
      } finally {
        busy = false;
        await load();
      }
    }

    body.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-act]');
      if (button) run(button.dataset.act, button);
    });
    const off = changes.on(() => { if (!busy) load(); });
    body.innerHTML = '<p class="muted">Carregando…</p>';
    load();
    return () => { request += 1; off(); };
  });
}
