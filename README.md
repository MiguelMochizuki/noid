# Noid

Investiga sozinho, prova com evidência, executa só com o seu aval — e desfaz quando você pedir.

[Leia a RFC do Noid](docs/rfc-noid.md)

[Respostas do guia do Hack IA Brasil](docs/noid-guia-hack-ia-brasil.md)

[Roteiro do pitch do Noid](docs/noid-roteiro-pitch.md)

[Avaliação adversarial](docs/avaliacao-adversarial-noid.md)

[Agente de resposta: Jev + Devin sobre o tráfego ao vivo](docs/agente-noid.md)

## Testar a demo online

A demo está publicada em https://noid-production-cafe8e9a.up.railway.app. Não precisa instalar nada.

1. Abra https://noid-production-cafe8e9a.up.railway.app/app.
2. Quando o app pedir a credencial de operador, cole:

   ```
   ubNGwj5obl7uj4d_jfyn1d5cKlqoHQnm
   ```

3. Abra um incidente. O detalhe mostra a decisão do agente, cada ferramenta que ele chamou e o BO (registro da ocorrência) com recomendações e próximos passos. O primeiro passo traz o link da sessão do Devin que decidiu o caso.

A mesma credencial abre o painel em `/` e a fila de operação em `/operacao`.

O que saber antes de testar:

- **Contenção simulada.** O conector é o simulador (`NOID_CONNECTOR=sim`). "Contido" significa que a regra foi aplicada no estado simulado. Nenhum tráfego real é bloqueado.
- **Dados sintéticos.** Os incidentes vêm do dataset de tráfego deste repositório. Não envie dados reais.
- **O agente age em incidentes novos.** Os incidentes da demo online já foram decididos. Para ver o agente decidir ao vivo, rode a demo local da próxima seção.
- **Credencial pública e temporária.** Ela dá acesso de operador só a esta demo e será revogada depois do Hack IA Brasil.

## Testar em um comando

Requer Python 3.12. Não precisa de login, chave de API nem banco externo.

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/noid demo
```

Abra http://localhost:8080/app. Em cerca de 2 minutos, um dia de tráfego de rede do dataset chega ao vivo. Os detectores abrem incidentes e o agente decide cada um:

- contém o dispositivo comprometido;
- só sinaliza equipamento clínico protegido;
- pede revisão humana quando a identidade é incerta;
- registra um BO com recomendações para a equipe.

Onde ver o resultado:

- **Painel:** `/app`, na aba Tarefas, e a fila em `/operacao`.
- **Decisões do agente:** `/api/agent`.
- **BO de um incidente:** `/incidents/9/bo`, a câmera com Mirai.

`noid demo --speed 0` envia o dia inteiro de uma vez. A demo usa o conector simulado, então "contido" significa a regra no estado simulado, sem efeito em tráfego real.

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

### App do operador

Com o servidor no ar, abra `http://localhost:8080/app`. É uma página estática
(ES modules e CSS, sem build) em `src/noid/app/`, servida pelo FastAPI e
alimentada pela API JSON:

- **Home:** chat com sugestões. As respostas são montadas a partir dos
  incidentes, investigações, dispositivos, ações e auditoria; não há chamada
  a modelo. Incidentes novos chegam como mensagens.
- **Tasks:** kanban dos incidentes pelo estado da API. Arrastar um cartão
  aprova, reverte ou encerra, sempre com confirmação; cartões em revisão de
  identidade não podem ser contidos. Os cursores mostram em qual incidente
  cada agente está trabalhando.
- **Agents:** atividade de cada agente a partir da auditoria.
- **Logs:** estatísticas por dispositivo e ações por dispositivo.

O nome do operador fica nas configurações (rodapé do menu lateral) e é o
autor das ações no modo laboratório. Com `NOID_ACCESS_JSON`, abra `/app` e
informe o token de operador quando solicitado. O aplicativo mantém o token em
memória até recarregar a página e o envia como `Authorization: Bearer` nas chamadas
à API. As credenciais não são gravadas no código nem em `localStorage`.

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

### Dossiê HTML para a demo

Após reverter a contenção no simulador, use **Abrir dossiê** ou **Baixar HTML**
no cartão do incidente. A CLI também exporta antes da reversão confirmada.
Nesse caso, o dossiê é parcial e inclui apenas as evidências já registradas:

```bash
.venv/bin/noid dossier 1 --out docs/dossie-demo.html
```

Abra o HTML no navegador. A tabela do Anexo A liga cada controle aos registros
do incidente. O estado observado e a trilha mostram a presença e, após a
reversão, a ausência da regra no simulador.

No painel do simulador, **Gerar relatório de prontidão** abre o formulário
para cada participante. Informe o nome do projeto e, se houver, o escopo.
Quando há incidentes com reversão confirmada, o formulário pré-seleciona o
primeiro da lista e inclui seu dossiê como exemplo de laboratório. Escolha
**Sem exemplo de laboratório** para baixar apenas o diagnóstico de lacunas.
Essa opção já vem selecionada quando a lista está vazia.
**Gerar e baixar HTML** salva um arquivo que pode ser aberto offline.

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

Antes de chamar o modelo, o Noid investiga: `investigate()` roda um loop
de ferramentas read-only (perfil do incidente, histórico de identidade
IP→ativo, histórico do ativo, contexto de pares, incidentes do segmento,
ações anteriores) e consolida um dossie com achados e recomendação
justificada — `contain` / `investigate` / `dismiss`. O dossie entra no
prompt do modelo e fica disponível para o operador:

```bash
.venv/bin/noid investigate 1          # dossie em markdown
.venv/bin/noid investigate 1 --json
curl localhost:8080/api/incidents/1/investigation
```

A investigação nunca age: recomenda, não executa. Ativo protegido,
identidade ambígua e contenção já ativa sempre caem em `investigate`.

### Ablacao da IA

Mede a contribuicao do modelo sobre os mesmos incidentes — criterio de
sucesso da RFC:

```bash
export NOID_MODEL_URL=http://localhost:11434
.venv/bin/noid ablate                 # relatorio markdown
.venv/bin/noid ablate --json          # saida estruturada
.venv/bin/noid ablate --out rel.md    # grava o relatorio
```

O comando monta um banco descartavel com as fixtures, roda a triagem do
modelo e compara com a politica deterministica de regras (linha de base):
distribuicao de recomendacoes, concordancia, cobertura e precisao das
evidencias citadas e latencia do modelo. Sem `NOID_MODEL_URL`, o relatorio mostra o
comportamento da linha de base (tudo `model_unavailable`).

### Agente de analise de trafego

Alem dos alertas Suricata, o Noid analisa registros de fluxo (NetFlow /
conn) com detectores de janela: port scan interno, propagacao e escrita
SMB, participacao em DDoS (taxa de pacotes, nao volume bruto),
exfiltracao, beaconing periodico, C2 estilo Mirai, DNS tunneling,
mineracao, brute force SSH inbound e comunicacao IoT para ASN/pais
suspeito. Cada deteccao vira um alerta EVE sintetico
(`source=noid-flow-detector`) e segue o mesmo pipeline: correlacao,
triagem, aprovacao humana, contencao e reversao.

```bash
# ingestao em lote (CSV do dataset ou JSONL)
.venv/bin/noid flows ingest data/netflow_flows.csv
.venv/bin/noid flows detect            # re-roda detectores no banco

# feed ao vivo (API; papel "flows" opcional nas credenciais)
curl -X POST localhost:8080/api/flows \
  -H 'content-type: application/json' \
  -d '{"flows": [{"ts_start": "...", "src_ip": "...", "dst_ip": "...", ...}]}'

# avaliacao contra o gabarito do dataset (banco descartavel)
.venv/bin/noid eval-flows
```

No dataset rotulado (`data/`), os detectores alcancam 100% de recall
nos 13 incidentes com zero falsos positivos por deteccao distinta —
ver `noid eval-flows` para o relatorio reproduzivel.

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
  agent.py       agente de resposta (Devin/LLM/regras): ferramentas, contenção e BO
  lab_dataset.py inventário do dataset NetFlow + replay ao vivo para a API
fixtures/        inventário, leases DHCP e replay EVE sintéticos
tests/           correlação + ciclo da ação
```

## Documentation Conventions

Docstrings no estilo Google, em português. A regra e um exemplo estão em
[CONTRIBUTING.md](CONTRIBUTING.md).

## API de remediação simulada

A API de laboratório recebe leases em `POST /api/device-observations/dhcp`
e alertas EVE JSON em `POST /api/events/suricata`. O lease requer IP,
segmento, início com fuso horário e um ativo conhecido ou MAC. Aplique o
lease antes de enviar o alerta e use uma janela ativa no relógio do
laboratório. O replay de arquivo continua disponível.

Para habilitar o fluxo automático em uma instância de laboratório:

```bash
export NOID_AUTO_REMEDIATE=1
export NOID_AUTO_REMEDIATE_DEVICE=cam-01
export NOID_AUTO_REMEDIATE_SIGNATURE='Synthetic lab alert'
.venv/bin/noid serve
```

Um alerta elegível é correlacionado e contido pelo simulador na mesma
requisição. Consulte `GET /api/connector/state` para confirmar o estado.
Para reverter, envie `{"operator":"ana"}` a
`POST /api/incidents/{id}/revert`. A auditoria está em `GET /api/audit`.
O modo automático começa desativado. Identidade ambígua e ativos
protegidos ficam para revisão. Use apenas em ambiente local com dados
sintéticos. O estado verificado representa o simulador.

A suíte `python -m pytest` inclui testes HTTP de ponta a ponta com
banco temporário.

## API autenticada com fila persistente

Use uma instância e um banco PostgreSQL por site, com um único processo
FastAPI. O comando `noid serve` inicializa as tabelas e escuta no loopback.
Em contêiner ou plataforma de deploy, defina `NOID_HOST=0.0.0.0` e a porta
em `NOID_PORT`; `PORT`, se a plataforma injetar, também vale.
Configure `NOID_DATABASE_URL` sem publicar as credenciais do banco.
[`.env.example`](.env.example) lista todas as variáveis com o padrão de cada uma.

Defina `NOID_ACCESS_JSON` com a seguinte estrutura. Substitua cada
placeholder por um token aleatório, exclusivo e com pelo menos 24
caracteres ASCII. Envie o token em `Authorization: Bearer <token>`.

```json
{
  "site": "lab",
  "suricata": {"sensor-01": "<token exclusivo do sensor>"},
  "dhcp": {"dhcp-01": "<token exclusivo do feed>"},
  "operator": {"ana": "<token exclusivo da operadora>"}
}
```

- O feed DHCP recebe um `receipt_id` estável para reenvios. O sensor
  Suricata recebe um `event_id` depois do commit que grava alerta e
  trabalho pendente. O worker inicia com o serviço e retoma a fila.
- O operador acompanha o trabalho em `GET /api/events/{event_id}`.
  A resposta indica `pending`, `processed` ou `failed`. Quando há
  incidente, consulte as evidências e ações em `GET /api/incidents/{id}`.
- A reversão HTTP usa o nome associado ao token. Com credenciais
  habilitadas, o nome enviado no JSON não determina autoria.
- A política automática continua desativada por padrão. Ative-a apenas
  com os seletores do simulador. Estado verificado significa consulta
  bem-sucedida ao simulador. Resultados incertos aparecem na ação.
- O banco fica vinculado ao site na primeira inicialização autenticada.
  Para um novo site, inicialize outro banco. Para manter a demo anterior,
  use um banco de laboratório separado sem `NOID_ACCESS_JSON`.

### Aceite em rede de laboratório

O teste de tráfego requer um ponto de controle isolado e dois dispositivos
de teste. Comece em observação e registre a conectividade de ambos.
Habilite a política para um único alvo, registre o tempo do alerta à
interrupção confirmada e verifique que o segundo dispositivo mantém a
conectividade. Após a reversão autenticada, confirme a retomada do tráfego
e compare com a trilha do incidente. A consulta do simulador, sozinha,
comprova apenas o estado simulado.


## Conector nftables nativo · laboratório Linux

O conector nativo é opt-in. Use um banco novo, a API autenticada, uma
instância dedicada e um namespace Linux descartável. Configure
`NOID_CONNECTOR=nftables`, `NOID_NFT_SEGMENT` e `NOID_NFT_PORT`. A
política de remediação continua desativada até que o operador configure
explicitamente o ativo e a assinatura autorizados.

O Noid verifica a topologia pré-provisionada e gerencia apenas elementos
IPv4 temporários em `inet noid_lab/blocked_v4`. O teste prepara uma
regra de entrada para uma porta TCP. O Noid não cria a tabela, o set nem a
chain. Mantenha o set exclusivo desta instância. Cada elemento carrega a
identidade da ação, e a expiração ocorre também no kernel.

O worker grava a aprovação e a ação pendente antes de chamar nftables.
A verificação consulta o estado do kernel. A reversão autenticada remove o
elemento da ação e consulta o estado novamente. A verificação de tráfego
é feita por sondagens independentes.

```sh
./scripts/test-nft-lab.sh
```

O teste cria uma rede Docker interna, dois clientes e um servidor
descartável. Apenas o servidor recebe `NET_ADMIN` para o namespace dele.
O teste verifica a interrupção do alvo, a continuidade do controle e a
restauração do alvo. O escopo do conector é entrada IPv4 em uma porta do
laboratório. Outras topologias e firewalls exigem validação própria.

Para verificar recuperação com PostgreSQL e nftables no mesmo laboratório:

```sh
NOID_TEST_POSTGRES_RECOVERY=1 sh scripts/test-nft-lab.sh
```

O teste encerra o processo do Noid depois da inclusão do elemento no
kernel e antes da confirmação no banco. O namespace e o PostgreSQL
descartáveis permanecem ativos. Ao reiniciar, o worker verifica a mesma
ação pendente sem criar outro elemento. O teste também confirma o
bloqueio seletivo e a restauração por reversão autenticada.

Em ambos os modos, o teste mantém sockets HTTP/1.1 abertos antes da
contenção. O socket do alvo recebe um reset ao trafegar durante a
contenção e continua inutilizável após a reversão. O alvo volta a
acessar o serviço por uma nova conexão. O cliente vizinho mantém seu
socket original durante todo o teste.
Um segundo socket do alvo fica ocioso durante a contenção e consegue
voltar a trafegar no mesmo socket depois da reversão nesta topologia.

Para verificar a recuperação da **reversão** com PostgreSQL e nftables:

```sh
NOID_TEST_POSTGRES_REVERSAL_RECOVERY=1 sh scripts/test-nft-lab.sh
```

O laboratório encerra o Noid após a remoção do elemento no kernel e antes
da confirmação no PostgreSQL. Ao reiniciar, o worker confirma a ausência
do elemento e conclui a mesma ação de reversão. O teste também sonda o
alvo e o vizinho enquanto o processo está fora do ar.

A variante `NOID_TEST_POSTGRES_CRASH_BEFORE_DELETE=1 sh scripts/test-nft-lab.sh`
interrompe o Noid antes da remoção. Após reiniciar, a mesma intenção
pendente remove o elemento e confirma a recuperação do acesso.

### Pausa das contenções no piloto

Reinicie a instância com `NOID_PAUSE_CONTAINMENT=1` e confirme
`containment_paused: true` em `GET /api/connector/state` com a credencial
de operador. A ingestão continua. Durante a pausa, o Noid recusa novas
aprovações de contenção e mantém as já pendentes sem tentar instalá-las,
inclusive quando alguém chama `POST /api/reconcile`.

A pausa preserva as regras já aplicadas. O operador ainda pode pedir
reversão autenticada, e o worker continua recuperando reversões pendentes
e tratando expirações. O TTL original continua correndo. Ao reiniciar com
`NOID_PAUSE_CONTAINMENT=0`, o Noid volta a avaliar as pendências usando a
validade da autorização e a identidade atual do alvo.

### Fila de operação

Com a API local em execução, abra `/operacao`. A fila lê os incidentes e as máquinas a cada dois segundos. O detalhe mostra os registros do sensor, as transições da ação e o resultado observado pelo conector. O operador pode registrar a revisão de uma contenção verificada ou de uma reversão confirmada. A revisão fica associada ao ID da ação no banco e na auditoria. Revisar preserva o estado do incidente. Com `NOID_ACCESS_JSON`, a página pede o token de operador na primeira chamada e o guarda só na aba (`sessionStorage`). `GET /api/operations` devolve os 500 incidentes mais recentes; `?limit=` aceita até 2000.

No laboratório local com conector simulado, inventário e lease válidos para cam-01, o botão **Enviar alerta de laboratório** aparece quando a política automática está habilitada para esse dispositivo e a assinatura `Noid lab: destino sinalizado`. O botão envia um alerta sintético pelo endpoint de ingestão. Alertas próximos podem ser correlacionados no mesmo incidente. Em instalações autenticadas, as rotas da fila usam a credencial de operador, e o alerta chega pelo sensor.

[Repasse da UI, quatro casos de laboratório e próxima entrega](docs/ui-operacional/README.md).

### Dossiê de evidências do piloto

Use um banco de laboratório com fixtures sintéticas. Depois do replay e da
reversão simulada, exporte o incidente com:

```sh
noid pilot-evidence 1 --synthetic --out piloto.html
```

O HTML offline reúne alertas, avaliação, autorizações, ações e auditoria.
Os registros apoiam os controles A.8.16, A.5.25, A.5.26, A.8.15 e A.5.28.
O estado lido no conector e o efeito no tráfego aparecem em campos distintos.

Para validar com evidências reais, o cliente precisa:

- Aprovar um segmento e as fontes de alerta e de identidade. Confirmar a
  cobertura do sensor e a qualidade do inventário ou DHCP.
- Indicar quem faz a triagem e autorizar o ativo, o ponto de controle, a
  janela e os operadores de contenção e reversão.
- Medir o tráfego antes, durante e depois do exercício e confirmar a
  reversão no segmento autorizado.
- Aprovar acesso, retenção e compartilhamento dos registros e revisar com
  compliance se as evidências são adequadas ao escopo do piloto.

O exportador atual é voltado ao laboratório sintético. A integração das
fontes reais e a coleta das medições de tráfego ficam para o piloto autorizado.

## Demo bancária local

Com Docker e Docker Compose v2.17 ou superior, rode na raiz do repositório:

```sh
docker compose -f docker-compose.bank-demo.yml up --build -d
docker compose -f docker-compose.bank-demo.yml logs -f app
```

Quando o log mostrar que o painel subiu, abra [Noid · demo bancária](http://127.0.0.1:18083/app#tasks).
Use a credencial local de operador `bank-demo-operator-token-local` quando o formulário solicitar.
O endereço alternativo pode ser configurado com `NOID_BANK_DEMO_PORT`.

O Compose carrega automaticamente a amostra bancária sintética no PostgreSQL dedicado.
O Kanban deve mostrar quatro incidentes de microdébitos em massa com evidências.
Em uma instalação nova, são esperados 5.008 fluxos persistidos, 330 duplicatas,
44 registros inválidos ignorados e 16 alertas emitidos. O detector usa a
telemetria da amostra. A demo permanece em observação, com conector simulado,
contenção pausada e notificações externas desabilitadas.

Para parar, use `docker compose -f docker-compose.bank-demo.yml down`.
Os dados ficam no volume dedicado. O serviço é publicado apenas em loopback
e as credenciais incluídas são exclusivas do laboratório sintético.
