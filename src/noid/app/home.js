// Home: chat with the Noid data. Composer and message structure adapted from daiku ui/v2/chat.js.
// There is no chat endpoint: each reply is assembled in the browser from the Noid API.
import {
  getIncidents, getIncident, getInvestigation, getDevices, getActions, getAudit, getConnector,
  PRIORITY, ACTION_STATUS, INCIDENT_STATUS, TRIAGE_STATUS, esc, formatDate, timeAgo, parseTriage, tag, operator,
} from './api.js';
import { icon } from './icons.js';
import { ring } from './brand.js';

const STORE_KEY = 'noid.home.chat';
const POLL_MS = 5000;

const TOPICS = [
  ['Incidentes abertos', 'Quais incidentes estão abertos?'],
  ['Precisa de revisão', 'Quais incidentes precisam de revisão?'],
  ['Contenções ativas', 'Quais contenções estão ativas?'],
  ['Máquinas', 'Quais máquinas o Noid conhece?'],
  ['Atividade recente', 'O que aconteceu recentemente?'],
];
const PROMPTS = [
  'Qual incidente é mais urgente agora?',
  'Me dê um resumo da situação',
  'Resuma o incidente #1',
];

const RECOMMENDATION = { contain: 'Conter', investigate: 'Investigar', dismiss: 'Descartar' };
const PRIORITY_RANK = { high: 0, medium: 1, low: 2 };
const ACTIVE_ACTIONS = new Set(['pending', 'applied', 'verified', 'reverting']);
const AUDIT_EVENT = {
  incident_opened: 'Incidente aberto', evidence_attached: 'Evidência anexada', triage: 'Triagem',
  incident_contained: 'Contenção aplicada', incident_reopened: 'Incidente reaberto', reconcile: 'Reconciliação',
  containment_paused: 'Contenção pausada', approval_refused: 'Aprovação recusada', job_failed: 'Falha no processamento',
  flows_loaded: 'Fluxos carregados', event: 'Evento ingerido',
};

// Safe HTML builders: every value from the API passes through esc().
const ref = (id) => `<button type="button" class="hm-ref" data-incident="${Number(id)}">#${Number(id)}</button>`;
const p = (html) => `<p>${html}</p>`;
const list = (items) => (items.length ? `<ul class="hm-list">${items.map((item) => `<li>${item}</li>`).join('')}</ul>` : '');
const open = (id, label = 'Abrir incidente') => `<button type="button" class="button button-outline hm-open" data-incident="${Number(id)}">${esc(label)} #${Number(id)}</button>`;
const strip = (text) => String(text ?? '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();

const CRITICALITY = { critical: 'crítica', high: 'alta', medium: 'média', low: 'baixa' };
const crit = (value) => esc(CRITICALITY[value] ?? value);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function machineOf(incident, devices) {
  const device = devices?.get(incident.asset_id);
  return device ? esc(device.name) : `${esc(incident.src_ip)} · ${esc(incident.segment)}`;
}
function byUrgency(a, b) {
  return (PRIORITY_RANK[a.priority] ?? 3) - (PRIORITY_RANK[b.priority] ?? 3) || b.id - a.id;
}
function incidentLine(incident, devices) {
  return `${ref(incident.id)} ${tag(incident.priority, PRIORITY)} ${esc(incident.signature)} <span class="muted">· ${machineOf(incident, devices)}</span>`;
}
async function deviceMap() {
  return new Map((await getDevices()).map((device) => [device.id, device]));
}
const isActive = (incident) => incident.status !== 'resolved';

// Intent handlers. Each returns HTML for an assistant reply.
async function overview() {
  const [incidents, devices, actions, connector] = await Promise.all([getIncidents(), deviceMap(), getActions(), getConnector()]);
  const active = incidents.filter(isActive);
  const openOnes = incidents.filter((i) => i.status === 'open');
  const high = openOnes.filter((i) => i.priority === 'high');
  const review = active.filter((i) => i.needs_review);
  const running = latestActions(actions).filter((a) => ACTIVE_ACTIONS.has(a.status));
  const urgent = openOnes.filter((i) => !i.needs_review).sort(byUrgency)[0];
  let html = p(`O Noid acompanha <strong>${incidents.length}</strong> incidentes e <strong>${devices.size}</strong> máquinas.`);
  html += list([
    `${openOnes.length} abertos, ${high.length} com prioridade alta`,
    `${incidents.filter((i) => i.status === 'contained').length} contidos e ${incidents.filter((i) => i.status === 'resolved').length} resolvidos`,
    `${review.length} aguardando revisão de identidade`,
    `${running.length} contenções ativas ou em andamento`,
  ]);
  if (urgent) html += p(`O mais urgente agora: ${incidentLine(urgent, devices)}`);
  if (connector.simulated) html += `<p class="hm-note">Conector simulado: a contenção não reflete tráfego real.</p>`;
  return html;
}

async function openIncidents() {
  const [incidents, devices] = await Promise.all([getIncidents('&status=open'), deviceMap()]);
  if (!incidents.length) return p('Nenhum incidente aberto no momento.');
  const sorted = [...incidents].sort(byUrgency);
  const urgent = sorted.find((i) => !i.needs_review);
  let html = p(incidents.length === 1 ? 'Há <strong>1</strong> incidente aberto:' : `Há <strong>${incidents.length}</strong> incidentes abertos, do mais urgente para o menos urgente:`);
  html += list(sorted.slice(0, 8).map((i) => incidentLine(i, devices) + (i.needs_review ? ' <span class="tag tag-neutral">revisão</span>' : '')));
  if (sorted.length > 8) html += p(`<span class="muted">E mais ${sorted.length - 8}. Veja todos em Tasks.</span>`);
  if (urgent) html += p(`Comece por ${ref(urgent.id)}: ${esc(urgent.reason)}`);
  return html;
}

async function needsReview() {
  const [incidents, devices] = await Promise.all([getIncidents('&needs_review=true'), deviceMap()]);
  const pending = incidents.filter(isActive);
  if (!pending.length) return p('Nenhum incidente aguardando revisão de identidade.');
  let html = p(`<strong>${pending.length}</strong> ${pending.length === 1 ? 'incidente precisa' : 'incidentes precisam'} de revisão antes de qualquer contenção. O Noid não aprova contenção quando a identidade da máquina não está clara.`);
  html += list(pending.sort(byUrgency).map((i) => `${incidentLine(i, devices)}<br><span class="hm-sub">${esc(i.review_reason || 'Motivo não informado')}</span>`));
  return html;
}

function latestActions(actions) {
  const latest = new Map();
  for (const action of actions) {
    const prev = latest.get(action.incident_id);
    if (!prev || action.id > prev.id) latest.set(action.incident_id, action);
  }
  return [...latest.values()];
}

async function containments() {
  const [actions, incidents, devices] = await Promise.all([getActions(), getIncidents(), deviceMap()]);
  const byId = new Map(incidents.map((i) => [i.id, i]));
  const running = latestActions(actions).filter((a) => ACTIVE_ACTIONS.has(a.status)).sort((a, b) => b.id - a.id);
  if (!running.length) return p('Nenhuma contenção ativa no momento.');
  let html = p(`${running.length === 1 ? '<strong>1</strong> contenção ativa ou em andamento' : `<strong>${running.length}</strong> contenções ativas ou em andamento`}:`);
  html += list(running.map((a) => {
    const incident = byId.get(a.incident_id);
    const where = incident ? machineOf(incident, devices) : esc(a.target_ip);
    const until = a.valid_until ? ` <span class="muted">· válida até ${esc(formatDate(a.valid_until))}</span>` : '';
    return `${ref(a.incident_id)} ${tag(a.status, ACTION_STATUS)} ${where}${until}`;
  }));
  return html;
}

async function machines() {
  const [devices, incidents] = await Promise.all([getDevices(), getIncidents()]);
  if (!devices.length) return p('Nenhuma máquina cadastrada no inventário.');
  const openBy = new Map();
  incidents.filter(isActive).forEach((i) => openBy.set(i.asset_id, (openBy.get(i.asset_id) ?? 0) + 1));
  const unknown = incidents.filter((i) => isActive(i) && i.asset_id == null).length;
  let html = p(`O inventário tem <strong>${devices.length}</strong> máquinas:`);
  html += list(devices.map((d) => {
    const count = openBy.get(d.id) ?? 0;
    const flag = count ? ` <span class="tag tag-threat">${plural(count, 'incidente ativo', 'incidentes ativos')}</span>` : '';
    const prot = d.protected ? ' <span class="tag tag-neutral tag-plain">protegida</span>' : '';
    return `<strong>${esc(d.name)}</strong> <span class="muted">· ${esc(d.asset_type)} · criticidade ${crit(d.criticality)}</span>${prot}${flag}`;
  }));
  if (unknown) html += p(`<span class="muted">${unknown} incidentes ativos vêm de origens sem máquina identificada.</span>`);
  return html;
}

async function machine(device) {
  const [incidents, devices] = await Promise.all([getIncidents(`&asset_id=${device.id}`), deviceMap()]);
  let html = p(`<strong>${esc(device.name)}</strong> <span class="muted">· ${esc(device.asset_type)} · criticidade ${crit(device.criticality)}</span>`);
  const facts = [];
  if (device.hostname) facts.push(`Hostname: <span class="mono">${esc(device.hostname)}</span>`);
  if (device.mac) facts.push(`MAC: <span class="mono">${esc(device.mac)}</span>`);
  if (device.protected) facts.push('Ativo protegido: o Noid recusa contenção automática.');
  if (device.notes) facts.push(esc(device.notes));
  html += list(facts);
  if (!incidents.length) return html + p('Nenhum incidente registrado para esta máquina.');
  html += p(`${plural(incidents.length, 'incidente registrado', 'incidentes registrados')}:`);
  html += list([...incidents].sort((a, b) => b.id - a.id).slice(0, 8).map((i) => `${incidentLine(i, devices)} ${tag(i.status, INCIDENT_STATUS)}`));
  return html;
}

async function incidentSummary(id) {
  const detail = await getIncident(id);
  if (detail.error || !detail.incident) return p(`Não encontrei o incidente #${Number(id)}.`);
  const i = detail.incident;
  const investigation = await getInvestigation(id).catch(() => null);
  const triage = parseTriage(i);
  const where = detail.asset ? `<strong>${esc(detail.asset.name)}</strong>` : 'origem sem máquina identificada';
  let html = p(`${ref(i.id)} ${tag(i.priority, PRIORITY)} ${tag(i.status, INCIDENT_STATUS)} <strong>${esc(i.signature)}</strong>`);
  html += p(`${where} <span class="muted">· ${esc(i.src_ip)} · ${esc(i.segment)} · aberto ${esc(timeAgo(i.opened_at))}</span>`);
  html += p(esc(i.reason));
  if (i.needs_review) html += `<p class="hm-note hm-warn">Precisa de revisão: ${esc(i.review_reason || 'identidade a confirmar')}. Contenção bloqueada até a revisão.</p>`;
  if (investigation) {
    html += `<p class="hm-label">Investigação</p>`;
    html += p(`Recomendação: <strong>${esc(RECOMMENDATION[investigation.recommendation] ?? investigation.recommendation)}</strong>. ${esc(investigation.justification)}`);
    html += list((investigation.findings ?? []).map(esc));
  }
  if (triage) {
    html += `<p class="hm-label">Triagem do modelo</p>`;
    html += p(`${esc(triage.summary)} <span class="muted">${esc(triage.suspicion_reason ?? '')}</span>`);
  } else if (i.triage_status && i.triage_status !== 'ok') {
    html += p(`<span class="muted">${esc(TRIAGE_STATUS[i.triage_status] ?? i.triage_status)}.</span>`);
  }
  const action = (detail.actions ?? []).at(-1);
  if (action) html += p(`Última ação: ${action.kind === 'revert' ? 'reversão' : 'contenção'} ${tag(action.status, ACTION_STATUS)}`);
  html += `<p>${open(i.id)}</p>`;
  return html;
}

async function recentActivity() {
  const rows = await getAudit('&limit=10');
  if (!rows.length) return p('Nenhuma atividade registrada ainda.');
  let html = p('Últimos registros da auditoria:');
  html += list(rows.map((row) => {
    const label = AUDIT_EVENT[row.event] ?? row.event;
    const target = row.entity === 'incident' && /^\d+$/.test(row.entity_id) ? ` ${ref(row.entity_id)}` : '';
    const detail = row.detail ? ` <span class="muted">· ${esc(row.detail)}</span>` : '';
    return `<span class="mono hm-time">${esc(timeAgo(row.at))}</span> <strong>${esc(label)}</strong>${target} <span class="muted">por ${esc(row.actor)}</span>${detail}`;
  }));
  return html;
}

function help(missed = false) {
  const intro = missed ? 'Não entendi essa pergunta. ' : '';
  return p(`${intro}Consigo responder com os dados do Noid sobre:`) + list([
    'resumo da situação e o incidente mais urgente',
    'incidentes abertos e os que precisam de revisão',
    'contenções ativas',
    'máquinas do inventário, ou uma máquina pelo nome',
    'um incidente específico, por exemplo "resuma o incidente #1"',
    'atividade recente da auditoria',
  ]);
}

async function answer(text) {
  const q = strip(text);
  const number = q.match(/#\s*(\d+)/) || q.match(/\b(?:incidente|ticket|caso)\s*(?:n[ºo.]?\s*)?(\d+)/);
  if (number) return incidentSummary(Number(number[1]));
  if (/\b(ajuda|help|o que voce|o que (eu )?posso|comandos)\b/.test(q)) return help();
  const devices = await getDevices();
  const named = devices.filter((d) => q.includes(strip(d.name))).sort((a, b) => b.name.length - a.name.length)[0];
  if (named) return machine(named);
  if (/revis|ambig|identidade|confirmar/.test(q)) return needsReview();
  if (/conten|contid|quarenten|bloquead|isolad|firewall/.test(q)) return containments();
  if (/urgent|priorit|aberto|pendente|incidentes|alertas/.test(q)) return openIncidents();
  if (/maquin|dispositiv|ativos|inventario|device|camera|equipamento/.test(q)) return machines();
  if (/atividade|recente|auditoria|aconteceu|historico|ultim|log/.test(q)) return recentActivity();
  if (/resum|situacao|visao geral|panorama|status|como esta|geral/.test(q)) return overview();
  return help(true);
}

function load() {
  try { return JSON.parse(sessionStorage.getItem(STORE_KEY)) ?? []; } catch { return []; }
}
function save(messages) {
  try { sessionStorage.setItem(STORE_KEY, JSON.stringify(messages.slice(-80))); } catch { /* storage blocked */ }
}

export function mount(root, shell) {
  let messages = load();
  let busy = false;
  let known = null;
  let timer = null;
  let alive = true;

  root.innerHTML = `
    <section class="hm" aria-label="Chat do Noid">
      <div class="hm-thread" role="log" aria-live="polite" aria-relevant="additions"></div>
      <div class="hm-dock">
        <div class="hm-dock-inner">
          <form class="hm-composer">
            <textarea rows="1" maxlength="1000" placeholder="Pergunte sobre incidentes, máquinas ou contenções" aria-label="Mensagem para o Noid"></textarea>
            <button class="hm-send" type="submit" aria-label="Enviar mensagem" title="Enviar mensagem">${icon('send')}</button>
          </form>
          <div class="hm-foot">
            <span class="mono">Respostas montadas a partir dos dados do Noid</span>
            <button type="button" class="button button-quiet hm-reset" hidden>Nova conversa</button>
          </div>
        </div>
      </div>
    </section>`;
  const thread = root.querySelector('.hm-thread');
  const form = root.querySelector('.hm-composer');
  const input = form.querySelector('textarea');
  const send = form.querySelector('.hm-send');
  const reset = root.querySelector('.hm-reset');

  const nearBottom = () => innerHeight + scrollY >= document.documentElement.scrollHeight - 120;
  const toBottom = () => scrollTo({ top: document.documentElement.scrollHeight });
  const update = () => { send.disabled = busy || !input.value.trim(); };
  const grow = () => { input.style.height = 'auto'; input.style.height = `${Math.min(input.scrollHeight, 160)}px`; };

  function bubble(message) {
    const node = document.createElement('article');
    node.className = `hm-msg hm-${message.role}${message.inbound ? ' hm-inbound' : ''}`;
    if (message.role === 'user') {
      node.innerHTML = `<div class="hm-bubble">${esc(message.text)}</div>`;
    } else {
      const label = message.inbound ? 'Mensagem recebida' : 'Noid';
      node.innerHTML = `<span class="hm-mark" aria-hidden="true">${ring()}</span><div class="hm-body"><p class="hm-meta"><span>${label}</span><time class="mono">${esc(formatDate(message.at))}</time></p><div class="hm-bubble">${message.html}</div></div>`;
    }
    return node;
  }

  function welcome() {
    const name = esc(operator.get());
    return `<div class="hm-welcome">
      <span class="hm-logo">${ring('brand-ring', 'Noid')}</span>
      <h1>Olá, ${name}</h1>
      <p>Pergunte sobre incidentes, máquinas, contenções e a atividade dos agentes. As respostas vêm dos registros do Noid.</p>
      <div class="hm-topics" aria-label="Tópicos sugeridos">${TOPICS.map(([label, prompt]) => `<button type="button" class="hm-chip" data-prompt="${esc(prompt)}">${esc(label)}</button>`).join('')}</div>
      <div class="hm-prompts" aria-label="Mensagens sugeridas">${PROMPTS.map((prompt) => `<button type="button" class="hm-prompt" data-prompt="${esc(prompt)}">${esc(prompt)}<span aria-hidden="true">${icon('send')}</span></button>`).join('')}</div>
    </div>`;
  }

  function followups() {
    return `<div class="hm-followups" aria-label="Sugestões">${TOPICS.map(([label, prompt]) => `<button type="button" class="hm-chip" data-prompt="${esc(prompt)}">${esc(label)}</button>`).join('')}</div>`;
  }

  function render() {
    thread.replaceChildren();
    reset.hidden = !messages.length;
    root.querySelector('.hm').classList.toggle('hm-empty', !messages.length);
    if (!messages.length) { thread.innerHTML = welcome(); return; }
    messages.forEach((message) => thread.append(bubble(message)));
    if (busy) thread.insertAdjacentHTML('beforeend', `<div class="hm-msg hm-assistant hm-typing" role="status"><span class="hm-mark" aria-hidden="true">${ring()}</span><div class="hm-dots" aria-label="Noid está montando a resposta"><i></i><i></i><i></i></div></div>`);
    else if (messages.at(-1)?.role === 'assistant') thread.insertAdjacentHTML('beforeend', followups());
  }

  function push(message, stick) {
    const follow = stick ?? nearBottom();
    messages.push({ at: new Date().toISOString(), ...message });
    save(messages);
    render();
    if (follow) requestAnimationFrame(toBottom);
  }

  async function ask(text) {
    const question = text.trim();
    if (!question || busy) return;
    busy = true;
    input.value = '';
    grow();
    update();
    push({ role: 'user', text: question }, true);
    let html;
    try {
      [html] = await Promise.all([answer(question), new Promise((done) => setTimeout(done, 350))]);
    } catch (error) {
      html = `<p class="hm-note hm-warn">Não consegui consultar a API do Noid agora. ${esc(error.message)}</p>`;
    }
    if (!alive) return;
    busy = false;
    update();
    push({ role: 'assistant', html });
    input.focus();
  }

  async function poll() {
    try {
      const incidents = await getIncidents();
      if (!alive) return;
      if (known) {
        const fresh = incidents.filter((i) => !known.has(i.id)).sort((a, b) => a.id - b.id);
        if (fresh.length) {
          const devices = await deviceMap().catch(() => new Map());
          fresh.forEach((i) => push({
            role: 'assistant', inbound: true,
            html: p(`Novo incidente ${ref(i.id)} ${tag(i.priority, PRIORITY)} ${esc(i.signature)} <span class="muted">· ${machineOf(i, devices)}</span>`)
              + (i.needs_review ? `<p class="hm-sub">${esc(i.review_reason || 'Identidade a confirmar')}</p>` : ''),
          }));
        }
      }
      known = new Set(incidents.map((i) => i.id));
    } catch { /* offline: try again on the next tick */ }
    if (alive) timer = setTimeout(poll, POLL_MS);
  }

  root.addEventListener('click', (event) => {
    const target = event.target.closest('[data-incident], [data-prompt]');
    if (!target || !root.contains(target)) return;
    if (target.dataset.incident) shell.openIncident(Number(target.dataset.incident));
    else ask(target.dataset.prompt);
  });
  form.addEventListener('submit', (event) => { event.preventDefault(); ask(input.value); });
  input.addEventListener('input', () => { grow(); update(); });
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      if (!send.disabled) form.requestSubmit();
    }
  });
  reset.addEventListener('click', () => {
    messages = [];
    save(messages);
    render();
    input.focus();
  });
  const offOperator = operator.onChange(() => { if (!messages.length) render(); });

  render();
  update();
  if (messages.length) requestAnimationFrame(toBottom);
  poll();

  return () => {
    alive = false;
    clearTimeout(timer);
    offOperator();
  };
}
