# Integração do front-end

Guia para quem constrói o dashboard do Noid. O front tem duas fontes de dados e elas ainda não se conectam:

| Fonte | O que traz | Como acessar |
|---|---|---|
| **API do Noid** (`src/noid/api.py`) | Incidentes ao vivo, evidências, aprovação, contenção, reversão e auditoria. Dados dos fixtures Suricata (`fixtures/`) | HTTP JSON em `http://localhost:8080` |
| **Dataset NetFlow** (`data/`) | 55 dispositivos de banco, saúde e educação, 21 mil fluxos com hash encadeado e o resultado do Jev | Arquivos CSV estáticos |

Na demo, a API cobre o fluxo do pitch (alerta → aprovação → contenção → reversão) e os CSVs cobrem a visão de rede e o placar do Jev. Seção 4 propõe como juntar as duas.

## 1. Subir o back-end

```bash
uv venv .venv && uv pip install -e ".[dev]"
.venv/bin/noid replay      # carrega fixtures/ e abre os incidentes
.venv/bin/noid serve       # API e painel em http://localhost:8080
```

O painel HTML em `/` já funciona e serve de referência do comportamento esperado. A documentação interativa gerada pelo FastAPI fica em `http://localhost:8080/docs`.

### CORS

A API **não habilita CORS**. Um front em outra porta (Vite em `:5173`, por exemplo) vai ser bloqueado pelo navegador. Há duas saídas:

- **Proxy de desenvolvimento (recomendado, não mexe no back-end):**
  ```js
  // vite.config.js
  export default { server: { proxy: { '/api': 'http://localhost:8080', '/incidents': 'http://localhost:8080' } } }
  ```
  O front chama `/api/...` na própria origem.
- **CORS no back-end:** adicionar `fastapi.middleware.cors.CORSMiddleware` em `create_app`, restrito à origem do front. Só faz sentido se o front for servido de outro domínio.

### Autenticação

Sem `NOID_ACCESS_JSON`, a API é aberta (modo laboratório) e o operador é só um nome. Com `NOID_ACCESS_JSON`, abra `/app` e informe o token de operador quando solicitado. O front guarda o token em `sessionStorage`, só na aba atual, e envia `Authorization: Bearer <token>` nas chamadas protegidas. O autor das ações vem do token, não do nome enviado no corpo. Nunca coloque tokens no código do front.

## 2. Endpoints que o front usa

Todas as datas vêm em ISO 8601 sem fuso (UTC).

| Método e rota | Para quê | Resposta |
|---|---|---|
| `GET /api/health` | Liveness (não exige credencial mesmo com `NOID_ACCESS_JSON`) | `{status, connector, simulated}` |
| `GET /api/incidents` | Lista de incidentes, do mais novo ao mais antigo. Filtros: `status`, `priority`, `needs_review`, `asset_id`, `limit` (máx. 1000), `offset` | Array de incidentes (campos abaixo) |
| `GET /api/incidents/{id}` | Tela de detalhe | `{incident, asset, evidence[], actions[], action_events[], approvals[]}`. Se o id não existir, vem `{"error": "incidente inexistente"}` com status 200 |
| `GET /api/incidents/{id}/timeline` | Linha do tempo unificada do incidente (eventos de ação + auditoria, ordenada) | Array `{at, source, ...}`, máx. 1000 itens; 404 se o incidente não existe |
| `GET /api/incidents/{id}/investigation` | Dossiê da investigação agêntica (achados + recomendação) | `{recommendation, justification, findings[], evidence_refs[], facts}`; 404 se não existe |
| `GET /api/devices` | Inventário de ativos | Array com `id, name, asset_type, criticality, protected, mac, hostname, notes` |
| `GET /api/assets/{id}` | Ativo + histórico de vínculos IP→ativo (`bindings`) | Objeto do ativo com `bindings[]`; 404 se não existe |
| `GET /api/events` | Observações recentes (alertas ingeridos). Filtros: `incident_id`, `segment`, `limit` | Array com colunas da observação + `incident_id` e `job_status` (`pending`/`processed`/`failed`/`null`) |
| `GET /api/events/{id}` | Status de processamento de um evento | `{event_id, incident_id, status}`; 404 se não existe |
| `GET /api/flows` | Fluxos de rede ingeridos (NetFlow/conn). Filtros: `segment`, `src_ip`, `dst_ip`, `proto`, `limit` | Array com todas as colunas de `flows` |
| `GET /api/actions` | Ações de contenção/reversão. Filtros: `incident_id`, `status`, `kind`, `limit` | Array de ações + campos da aprovação (`operator`, `target_ip`, `scope_segment`, `ttl_seconds`, `valid_until`) |
| `POST /api/incidents/{id}/approve` | Aprovar e conter (JSON) | Corpo abaixo. Resposta `{approval_id, ok, action_id, status, detail}`; 409 se a política recusar, 422 sem operador, 404 se o incidente não existe |
| `POST /incidents/{id}/approve` | Mesma aprovação via formulário HTML | Formulário, não JSON. Responde 303 para `/` |
| `POST /api/incidents/{id}/revert` | Reverter a contenção | Corpo `{"operator": "ana"}`. Resposta `{ok, action_id, status, detail}`; 409 se não houver o que reverter |
| `POST /incidents/{id}/revert` | Reversão via formulário HTML | Formulário. Responde 303 |
| `POST /api/incidents/{id}/triage` | Rodar a triagem do modelo local | Resposta `{incident_id, status, error, output}`; `status` ∈ `ok`/`model_unavailable`/`failed`/`rules_only`; 404 se o incidente não existe |
| `POST /incidents/{id}/triage` | Mesma triagem via formulário HTML | Formulário vazio. Responde 303 |
| `POST /api/incidents/{id}/resolve` | Encerrar o incidente como `resolved` (ex.: falso positivo). Recusa 409 enquanto houver contenção ativa — reverta antes | Corpo `{"operator": "ana", "note": "opcional"}`. Resposta `{incident_id, status}`; idempotente |
| `GET /api/connector/state` | Estado atual do bloqueio | `{simulated, connector, notice, containment_paused, knobs, state[]}` |
| `POST /api/reconcile` | Resolver ações pendentes e expiradas | Resumo da reconciliação |
| `GET /api/audit` | Linha do tempo de auditoria. Filtros: `actor`, `event`, `entity`, `entity_id`, `limit` (máx. 1000), `offset` | Array com `id, at, actor, event, entity, entity_id, detail` |

### Campos de um incidente

`id, subject_key, asset_id, segment, src_ip, signature, signature_id, rule_version, status, needs_review, review_reason, priority, reason, triage_status, triage_json, window_start, window_end, opened_at`

- `priority`: `high`, `medium` ou `low`.
- `needs_review = true`: identidade ambígua ou IP desconhecido. **Não mostrar o botão de aprovar**; mostrar `review_reason`.
- `triage_json`: texto JSON com o parecer do modelo (resumo, motivo, evidências, recomendação). Faça `JSON.parse` e trate `null`, porque o modelo é opcional.

### Estados de uma ação

`actions[].status` percorre `pending → applied → verified`, e na reversão `reverting → reverted`. Também pode terminar em `failed`, `blocked` ou `indeterminate`. O front precisa mostrar cada um com rótulo próprio. Em especial, `indeterminate` não é sucesso. As cores que o painel HTML usa estão em `STATUS_TAGS`, em `api.py`.

### Aprovar (JSON)

```js
const res = await fetch(`/api/incidents/${id}/approve`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ operator: 'ana', ttl_seconds: 1800 }),
});
const result = await res.json();  // {approval_id, ok, action_id, status, detail}
```

`ttl_seconds` aceita 1–86400 (padrão 1800) e `idempotency_key` é opcional — sem ela, a chave default é `api-{incident_id}-{operator}`, então um duplo clique do mesmo operador não duplica a aprovação. Reutilizar uma chave de outro incidente retorna 409. Uma recusa da aprovação (por exemplo, ativo protegido ou contenção pausada) retorna 409 com o motivo e registra `approval_refused` na auditoria. Se a identidade mudar e a execução for bloqueada após a aprovação, a resposta é 200 com `ok: false` e `status: "blocked"`. O formulário `/incidents/{id}/approve` continua existindo para o painel HTML e responde 303 em vez de JSON — prefira o endpoint `/api/` no front.

### Aviso de simulação

Enquanto `GET /api/connector/state` responder `simulated: true`, o front **precisa** exibir o texto de `notice`. A contenção é simulada e não reflete tráfego real; o pitch e a RFC dependem dessa transparência.

## 3. Dados do dataset NetFlow (CSV)

Leia os arquivos de `data/` como estáticos, copiando-os para a pasta `public/` do front ou servindo-os de outro jeito, e faça o parse com uma biblioteca de CSV (PapaParse, d3-dsv). O `netflow_flows.csv` tem 8,8 MB; carregue uma vez e agregue no cliente, ou gere agregados com um script.

| Tela | Arquivo e colunas |
|---|---|
| Mapa de dispositivos | `devices.csv`: `device_id, sector, device_type, is_iot, status, pior_severidade, anomalias` |
| Fluxos por hora | `netflow_flows.csv`: `ts_start, sector, device_id, classe, risk_score` |
| Detalhe de um fluxo | `netflow_flows.csv`: `src_ip, dst_ip, dst_port, protocol, bytes, packets, dst_country, evidencia, mitre_attack` |
| Placar do Jev | `netflow_flows_jev.csv`: `jev_verdict, jev_category, jev_p_attack, jev_acerto_binario`. Resumo pronto em `jev_report.json` (`geral.f1`, `zero_day.recall`, `incidentes_detectados`) |
| Selo de integridade | `prev_hash` e `record_hash` |

Os arquivos `netflow_flows_jev.csv` e `jev_report.json` só existem depois de rodar `integrations/jev/run_simple_jev.sh` (ver `integrations/jev/README.md`).

**Selo "log íntegro".** Cada `record_hash` é o SHA-256 de `prev_hash` concatenado ao JSON da linha, com chaves ordenadas. A verificação de referência é `data_generator/verify_chain.py`. No front, o mais simples é rodar o script no build e mostrar o resultado. Recalcular no navegador exige reproduzir exatamente a serialização do Python (`json.dumps(sort_keys=True, ensure_ascii=False)`, inteiros e floats como no gerador); qualquer diferença dá falso alarme de adulteração.

**Não misture gabarito e IA na mesma cor.** `classe` e `severity` são o gabarito do gerador; `jev_verdict` é o que a IA concluiu. Mostre os dois lado a lado, porque o valor da demo é ver onde eles concordam.

## 4. Juntando as duas fontes

Os incidentes da API vêm dos alertas Suricata em `fixtures/` e do feed de fluxos. Desde o agente de tráfego, fluxos postados em `POST /api/flows` passam pelos detectores de `src/noid/detect.py` (beaconing, scan, exfiltração, DDoS etc.) e os alertas gerados caem no mesmo pipeline de correlação — `GET /api/flows` lista o que foi ingerido. Para que um fluxo do dataset apareça como incidente, basta ingeri-lo; não é preciso emitir um alerta EVE manual por fluxo.

O que ainda falta: cadastrar os 55 dispositivos de `devices.csv` no inventário e gerar leases DHCP para eles (`POST /api/device-observations/dhcp`), para que os fluxos resolvam identidade de ativo. Enquanto isso não existir, apresente as duas fontes como telas separadas e diga isso no pitch.

## 5. Checklist antes da demo

- [x] App servido pelo FastAPI na mesma origem e chamadas `/api` com autenticação de operador quando habilitada.
- [ ] Aviso de simulação visível sempre que `simulated: true`.
- [ ] Incidentes com `needs_review` sem botão de aprovar.
- [ ] Depois de aprovar ou reverter, o front recarrega o detalhe e a auditoria.
- [ ] Estados `indeterminate` e `failed` com destaque próprio.
- [ ] `jev_report.json` gerado antes da apresentação, sem depender da API do Featherless ao vivo.
