# Xeque

Xeque no golpe antes do mate na sua conta.

[Leia a RFC do Noid](docs/rfc-noid.md)

## Demo de laboratório

Primeira fatia local e reproduzível do fluxo da RFC: replay de alertas
Suricata (EVE JSON) + observações DHCP sintéticas → correlação temporal
IP→ativo → incidente com evidências → aprovação explícita → contenção via
**conector simulado** → verificação por leitura de estado → reversão.

> **O conector é simulado.** O estado exibido no painel e em `simctl state`
> é mantido pelo próprio Noid e **não reflete tráfego real**. A comprovação
> de efeito no tráfego fica para o laboratório isolado (OPNsense, ver RFC).

### Subir a demo

```bash
uv venv .venv && uv pip install -e ".[dev]"
# ou: python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"

.venv/bin/noid replay          # ingere fixtures/ e correlaciona
.venv/bin/noid serve           # painel em http://localhost:8080
```

O banco padrão é SQLite (`noid-lab.db`), sem dependência externa. O caminho
do piloto usa PostgreSQL (RFC):

```bash
docker compose up -d db
export NOID_DATABASE_URL="postgresql+psycopg://noid:noid@localhost:54329/noid"
uv pip install -e ".[dev,postgres]"   # driver psycopg
```

### O que o replay mostra

`fixtures/` produz 8 incidentes cobrindo os casos de borda:

| Caso | Fixture | Resultado |
|---|---|---|
| Evento duplicado | `flow_id` 1001 repetido | deduplicado por `(source, event_id)` |
| IP reutilizado | `10.20.30.42` 09:30 e 11:00 | printer-01 e cam-02, incidentes distintos |
| IP em 2 segmentos | `10.0.50.7` iot-cam + corp-user | cam-07 e ws-07, um incidente cada |
| Ativo protegido | plc-01 (`protected`) | incidente abre; aprovação é recusada |
| Identidade ambígua | `10.20.30.55` (inventário vs DHCP) | vai para revisão, sem ativo |
| IP desconhecido | `10.20.30.77` | vai para revisão, sem ativo |
| Modelo indisponível | sem `NOID_MODEL_URL` | `model_unavailable`; incidente segue triável |

### Ciclo da ação (CLI — o painel faz o mesmo)

```bash
.venv/bin/noid approve 1 --operator ana --ttl 1800   # aprova + executa
.venv/bin/noid simctl state                        # estado simulado
.venv/bin/noid revert 1 --operator ana             # reverte e confere
```

Cada aprovação registra operador, alvo, escopo e validade; a identidade
IP→ativo é **revalidada** antes de executar. Toda transição entra na trilha
de auditoria (`/api/audit`).

### Atraso/timeout do conector

```bash
.venv/bin/noid simctl chaos timeout_next 1    # timeout sem aplicar
.venv/bin/noid approve 3 --operator ana       # fica pendente
.venv/bin/noid reconcile                      # consulta estado e reaplica

.venv/bin/noid simctl chaos timeout_after_write 1  # timeout após aplicar
.venv/bin/noid approve 4 --operator ana       # verifica via consulta
.venv/bin/noid simctl chaos latency_ms 800    # atrasa toda chamada
```

No timeout, o estado é **consultado antes de repetir** — se a regra já
consta, a ação é reconciliada sem reaplicar.

### Expiração

```bash
.venv/bin/noid approve 1 --operator ana --ttl 45
sleep 50 && .venv/bin/noid reconcile          # reverte a expirada
```

### Triagem com modelo local (opcional)

```bash
ollama pull qwen2.5:3b && ollama serve
export NOID_MODEL_URL=http://localhost:11434
.venv/bin/noid replay --triage                # ou botão no painel
```

O modelo responde em esquema validado (resumo, motivo, evidências,
recomendação). Indisponível ou resposta inválida: o incidente permanece
aberto para triagem humana.

### Testes

```bash
.venv/bin/python -m pytest
```

26 testes cobrem correlação (dedup, IP reutilizado, IP entre segmentos,
ambiguidade) e o ciclo da ação (aprovação idempotente, revalidação, timeout,
ativo protegido, expiração, reversão).

### Limites desta fatia

- Conector simulado: "verificado" = regra presente no estado mantido pelo
  Noid, não efeito no tráfego. Sessões abertas e cobertura do sensor
  dependem de topologia real.
- Autenticação do operador é um campo de nome; autorização e papéis ficam
  para a API do piloto.
- Um operador por vez; o reconciliador não roda em daemon (`noid reconcile`
  é manual ou via `POST /api/reconcile`).

## Layout

```
src/noid/
  ingest.py      replay EVE JSON + DHCP + inventário (dedup)
  correlate.py   identidade temporal IP+segmento→ativo, incidentes
  triage.py      regras + modelo local opcional (esquema validado)
  actions.py     aprovação, revalidação, execução, reversão, auditoria
  connector.py   conector simulado (estado consultável + knobs de caos)
  api.py         painel do operador + API JSON
  cli.py         noid replay/serve/approve/revert/simctl/reconcile
fixtures/        inventário, leases DHCP e replay EVE sintéticos
tests/           correlação + ciclo da ação
```
