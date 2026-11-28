# Validar notificações do Noid no Slack

Use um workspace de teste autorizado, um canal privado e o alerta sintético
deste repositório. Rode um processo Noid por site, como na configuração
suportada. O aceite é um cartão no canal, com o mesmo ID de incidente
na API e na auditoria, inclusive após repetir o alerta.

## Preparar o ambiente

1. No workspace de teste, instale um Slack App com o escopo de bot
   `chat:write`. Convide o app para o canal privado e copie o ID do canal.
2. Na raiz do repositório, abra um shell Bash. Crie credenciais descartáveis
   para o Noid e um banco separado.

```bash
noid_lab_dir=$(mktemp -d)
export NOID_DATABASE_URL="sqlite:///$noid_lab_dir/noid.db"
export NOID_CONNECTOR=sim
unset NOID_AUTO_REMEDIATE NOID_SLACK_DETAIL_URL
export NOID_SLACK_ENABLED=1
read -r -p 'ID do canal privado: ' NOID_SLACK_CHANNEL
read -rs -p 'Token do bot: ' NOID_SLACK_BOT_TOKEN
printf '\n'
export NOID_SLACK_CHANNEL NOID_SLACK_BOT_TOKEN

export NOID_SENSOR_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
export NOID_OPERATOR_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
export NOID_ACCESS_JSON=$(python3 - <<'PY'
import json, os, secrets
print(json.dumps({
    "site": "lab",
    "suricata": {"lab-sensor": os.environ["NOID_SENSOR_TOKEN"]},
    "operator": {"lab-operator": os.environ["NOID_OPERATOR_TOKEN"]},
    "dhcp": {"lab-dhcp": secrets.token_urlsafe(32)},
}))
PY
)
uv run noid serve --port 18080 &
noid_lab_pid=$!
```

Aguarde o painel anunciar que está no ar. Opcionalmente, antes de iniciar o
painel, configure `NOID_SLACK_DETAIL_URL` com a base HTTPS de detalhe de
incidente do ambiente de teste, sem credenciais nem parâmetros. O remetente
acrescenta `/<incident_id>`. Use essa opção se a URL exigir autenticação e o
analista puder abri-la.

## Enviar e conferir

Os exemplos usam `jq`.

```bash
base=http://127.0.0.1:18080
post_alert() {
  curl -fsS "$base/api/events/suricata" \
    -H "Authorization: Bearer $NOID_SENSOR_TOKEN" \
    -H 'Content-Type: application/json' \
    --data-binary @fixtures/slack-alert.json
}
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
first=$(post_alert)
printf '%s\n' "$first"
event_id=$(jq -er '.event_id' <<< "$first")

for attempt in {1..15}; do
  result=$(curl -fsS "$base/api/events/$event_id" \
    -H "Authorization: Bearer $NOID_OPERATOR_TOKEN")
  if jq -e '.status == "processed"' <<< "$result" >/dev/null; then
    break
  fi
  sleep 1
done
incident_id=$(jq -er 'select(.status == "processed").incident_id' <<< "$result")
printf 'Ingestão iniciada em %s UTC, evento %s, incidente %s\n' \
  "$started_at" "$event_id" "$incident_id"
```

1. Confira um cartão no canal privado com ID, prioridade, horário de abertura
   e texto fixo. Verifique que IP, nome do ativo, assinatura e evidência
   não aparecem. Se configurou o link, abra-o com sua conta de teste.
2. Confira `incident_opened`, `slack_notification_enqueued` e
   `slack_notification_sent` para o mesmo incidente.

```bash
curl -fsS "$base/api/audit" -H "Authorization: Bearer $NOID_OPERATOR_TOKEN" |
  jq --arg id "$incident_id" \
    '.[] | select(.entity == "incident" and .entity_id == $id) |
     {at, event, detail}'
post_alert
```

3. Confirme que o replay retorna `status: duplicate` com o mesmo `event_id`.
   Confira que segue existindo um único cartão e um único registro de entrega
   confirmada. Guarde o ID do evento, o ID do incidente, o link do cartão,
   `channel` e `ts` da auditoria e o intervalo de `started_at` até
   `slack_notification_sent.at` (UTC).

Um `429` respeita o `Retry-After` antes do próximo envio ao canal, mesmo se
a entrega atual esgotar as tentativas. Falhas antes do envio também podem
ser tentadas novamente. Para
`slack_notification_indeterminate`, confira o canal pelo ID do incidente.
Timeout, resposta ambígua e envio interrompido podem ter produzido um cartão.
O Noid não reenvia automaticamente esses casos. Se houver
`slack_notification_failed`, confira as permissões e o ID do canal.

Ao terminar, pare o processo do teste com `kill "$noid_lab_pid"` e encerre o
shell para limpar as variáveis. O caminho do banco descartável está em
`$noid_lab_dir`. Remova o app do canal se ele foi convidado só para o teste.
