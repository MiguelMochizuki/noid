# Agente de resposta do Noid

O agente atua em cada incidente novo, sem esperar aprovação. Ele consulta o incidente e os fluxos do dispositivo, pede a opinião do Jev e roda a investigação read-only. Em seguida decide, pode cortar o acesso de rede do dispositivo e registra um **BO**, o registro interno da ocorrência, com recomendações e próximos passos para a equipe. O operador revisa o resultado depois, na fila de operação.

```
data/netflow_flows.csv ──noid agent replay──▶ POST /api/flows ──detectores──▶ incidente
                                                                              │
                     Devin (API) ou LLM ou regras ◀── ferramentas do Noid ◀───┘
                       │ consultar_incidente · consultar_fluxos · classificar_com_jev (Jev)
                       │ investigar · consultar_playbook · conter_dispositivo · registrar_bo
                       ▼
             contenção pelo conector  +  BO em /api/incidents/{id}/agent e /incidents/{id}/bo
```

## Rodar a demo

```bash
uv pip install -e ".[dev]"
export NOID_DATABASE_URL=sqlite:////tmp/noid-agente.db
.venv/bin/noid agent seed                      # 55 dispositivos de data/devices.csv
NOID_AGENT=1 NOID_AGENT_JEV=1 .venv/bin/noid serve --port 8080 &
.venv/bin/noid agent replay --speed 720        # 24h de fluxos em ~2 min
curl localhost:8080/api/agent                  # decisão de cada incidente
open http://localhost:8080/incidents/9/bo      # BO da câmera Mirai
```

`--speed 0` envia tudo sem esperar. Com credenciais (`NOID_ACCESS_JSON`), exporte `NOID_FEED_TOKEN` com o token do sensor de fluxos antes do replay.

Sem servidor, `noid agent run` processa os incidentes pendentes do banco uma vez e `noid agent bo ID --out bo.html` exporta o BO.

## Quem decide (`NOID_AGENT_BRAIN`)

| Cérebro | Quando | Configuração |
|---|---|---|
| `devin` | padrão quando `DEVIN_API_KEY` e `DEVIN_ORG_ID` existem | `DEVIN_API_KEY` (`cog_…`), `DEVIN_ORG_ID` (`org-…`) e `NOID_AGENT_URL`, a URL pública do Noid alcançável pela sessão do Devin. Opcionais: `NOID_AGENT_DEVIN_MAX_ACU` (2), `NOID_AGENT_DEVIN_TIMEOUT` (600 s) e `NOID_AGENT_DEVIN_POLL_S` (10 s) |
| `llm` | API compatível com OpenAI (Featherless, Ollama) | `NOID_AGENT_LLM_URL`, `NOID_AGENT_MODEL`, `NOID_AGENT_LLM_KEY` e `NOID_AGENT_MAX_TOKENS` (2048). No Featherless, sem `NOID_AGENT_LLM_KEY`, usa a `FEATHERLESS_API_KEY` do Jev |
| `devin-cli` | Devin CLI local, por MCP | `NOID_DEVIN_BIN` e `NOID_AGENT_DEVIN_PERMISSION`. No modo `smart`, o CLI recusa as chamadas MCP: libere as ferramentas do servidor `noid` antes de usar |
| `regras` | sem cérebro configurado ou quando o escolhido falha | — |

Para usar o Featherless no lugar do Devin:

```bash
export FEATHERLESS_API_KEY=...                 # mesma chave do Jev
export NOID_AGENT_BRAIN=llm NOID_AGENT_LLM_URL=https://api.featherless.ai/v1
export NOID_AGENT_MODEL=Qwen/Qwen3.8-27B       # tool_use: true em GET /v1/models
```

`GET https://api.featherless.ai/v1/models` lista os modelos com `features.tool_use`. `Qwen/Qwen3.8-27B`, `Qwen/Qwen3.6-35B-A3B` e `moonshotai/Kimi-K3` responderam com tool calls corretos. O Featherless exige `max_tokens` abaixo do contexto do plano, que é de 32k no Qwen3.8-27B. O raciocínio que os modelos Qwen3 devolvem entra no passo a passo da execução como `raciocinio`.

Com o cérebro `devin`, o Noid cria uma sessão na API v3 (`POST /v3/organizations/{org}/sessions`). O token da execução vai em `session_secrets` como `NOID_AGENT_TOKEN`. A sessão chama `POST {NOID_AGENT_URL}/agent-tools/<ferramenta>` com esse token, e `GET /agent-tools` lista os parâmetros. O token vale só para aquele incidente e só enquanto a execução existe. O Noid acompanha a sessão até `registrar_bo` responder `ok`. Se a sessão terminar sem BO, ou se a API falhar, o roteiro por regras conclui o trabalho, e o motivo fica em `error`.

## Guardrails (no backend, valem para qualquer cérebro)

- `conter_dispositivo` passa pela mesma política da aprovação humana: identidade revalidada, ativo protegido, pausa (`NOID_PAUSE_CONTAINMENT`) e um alvo por vez. A contenção expira em `NOID_AGENT_TTL` segundos (padrão 3600) e pode ser revertida pela API de sempre.
- Equipamentos clínicos e o núcleo bancário são cadastrados como protegidos (`PROTECTED_TYPES` em `lab_dataset.py`). O agente só sinaliza esses casos.
- Toda telemetria devolvida ao modelo vem rotulada como `untrusted_evidence`.
- `registrar_bo` recusa IDs de evidência de outro incidente e uma decisão incoerente com a ação real (`contido` só quando a contenção foi aceita). Também filtra códigos MITRE inválidos.
- O replay remove as colunas do gabarito (`label`, `classe`, `anomaly_type`, `evidencia`, `app_guess` etc.).

## Pedido de decisão no Slack

Quando a decisão é `sinalizado` ou `revisao_humana`, o agente não age e pede a decisão de uma pessoa. O cérebro (Devin, Qwen no Featherless ou outro LLM) escreve esse pedido em `mensagem_slack`, no próprio `registrar_bo`. O backend recusa o BO sem a mensagem, e o roteiro por regras gera uma mensagem fixa.

Com `NOID_SLACK_ENABLED=1`, `NOID_SLACK_CHANNEL` e `NOID_SLACK_BOT_TOKEN` (as mesmas variáveis de [runbook-slack-notifications.md](runbook-slack-notifications.md)), o Noid envia a mensagem ao canal assim que o BO é gravado. Se `NOID_AGENT_URL` estiver definida, a mensagem leva o link do BO.

A mensagem vai **como o modelo escreveu, com IP e nome do dispositivo**. Isso é diferente do cartão de incidente novo, que é sanitizado. Use um canal privado do SOC.

O desfecho fica em `bo.slack.status` (`sent`, `failed`, `indeterminate`, `retry`, `nao_configurado` ou `erro_config`) e na auditoria (`agent_slack_*`). Cada pedido tem uma tentativa. Se o processo cair entre gravar o BO e enviar, o agente reenvia o pedido na próxima partida; nesse caso pode sair uma mensagem duplicada.

## Jev

`NOID_AGENT_JEV=1` liga o Simple Jev (demo pública da Featherless, até 2 req/s). Com `FEATHERLESS_API_KEY` e `SIMPLE_JEV_URL`, usa o plano pago. Cada chamada leva um exemplo rotulado por categoria, de `fixtures/jev-examples.json`. Os exemplos vêm da primeira metade do dia, a mesma separação temporal da integração em lote. Ao contrário do lote, ransomware, túnel DNS e beaconing também têm exemplo. No roteiro por regras, o Jev só veta a contenção quando classifica o fluxo como `normal`.

## Limites

- No conector simulado, "contido" significa que a regra está no estado simulado. Isso não é efeito medido no tráfego.
- O agente processa o incidente assim que ele abre. Evidências que chegam depois entram no incidente, mas não reabrem o BO.
- Os detectores ainda erram o tipo em parte das detecções (`noid eval-flows`: precisão de 50%), e o BO herda o tipo do detector.
