// The agents that work inside Noid. Shared by Tasks (cursor colors) and Agents (activity).
// Colors avoid orange and green, which are reserved for threat and protection.
// `actors` and `events` match rows of GET /api/audit to an agent.
export const AGENTS = [
  {
    id: 'correlacao',
    name: 'Correlação',
    description: 'Recebe os alertas do sensor, identifica a máquina pelo IP e segmento e abre ou alimenta o incidente.',
    color: '#6ea8fe',
    actors: ['noid', 'replay'],
    events: ['incident_opened', 'evidence_attached', 'event', 'flows_loaded'],
  },
  {
    id: 'investigacao',
    name: 'Investigação',
    description: 'Cruza o histórico da máquina, destinos e outros incidentes do segmento e recomenda conter ou observar.',
    color: '#b18cff',
    actors: [],
    events: [],
  },
  {
    id: 'triagem',
    name: 'Triagem',
    description: 'Roda o modelo local sobre o dossiê e devolve resumo, motivo e recomendação. Sem modelo, usa só as regras.',
    color: '#5fd4e0',
    actors: ['noid'],
    events: ['triage'],
  },
  {
    id: 'contencao',
    name: 'Contenção',
    description: 'Aplica a quarentena aprovada no firewall, verifica o estado da regra e reconcilia ações pendentes.',
    color: '#f28bd0',
    actors: ['noid:auto-remediation', 'noid'],
    events: ['incident_contained', 'incident_reopened', 'reconcile', 'containment_paused'],
  },
  {
    id: 'expiracao',
    name: 'Expiração',
    description: 'Desfaz contenções cujo prazo de validade terminou e registra a reversão.',
    color: '#e6d36a',
    actors: ['noid:expiry'],
    events: [],
  },
];

export const agentById = (id) => AGENTS.find((agent) => agent.id === id);

// Which agent produced an audit row, or null for a human operator.
export function agentForAudit(row) {
  const byActor = AGENTS.find((agent) => agent.actors.includes(row.actor) && (agent.events.length === 0 || agent.events.includes(row.event)));
  if (byActor) return byActor;
  if (row.actor?.startsWith('noid')) return AGENTS.find((agent) => agent.events.includes(row.event)) ?? null;
  return null;
}
