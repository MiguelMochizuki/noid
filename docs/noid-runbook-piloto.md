# Runbook do piloto · Noid

Procedimento operacional do piloto, em duas etapas:

1. **Ensaio 0 — Observação** (este documento, executável): instância
   dedicada, PostgreSQL dedicado, conector **simulado**, contenção
   **pausada**, sem automação e sem Slack. Prova ingestão autenticada,
   correlação, trilha de auditoria e estabilidade dos clientes — sem
   tocar em firewall ou tráfego. Referência: `scripts/test-observation-lab.sh`.
2. **Ensaios seguintes — Contenção** em laboratório isolado: contenção
   automática sob política pré-autorizada, com reversão autenticada e
   evidência completa. Referência de execução: `scripts/test-nft-lab.sh`
   em `6dffa29` (E2E padrão e recuperação PostgreSQL + nftables). A
   contenção no cliente exige autorização específica e a ficha de
   topologia preenchida — ver "Pendências do operador do cliente".

---

## Ensaio 0 — Observação (primeiro ensaio)

### Configuração obrigatória

Instância e banco novos, credenciais próprias do ensaio, sem reutilizar
nada de outra execução:

| Variável | Valor | Efeito |
|---|---|---|
| `NOID_CONNECTOR` | `sim` | Estado de regras mantido no banco; nenhuma atuação sobre tráfego. |
| `NOID_PAUSE_CONTAINMENT` | `1` | Bloqueia execução de contenções, inclusive as já autorizadas. Registrado na trilha (`containment_paused`). |
| `NOID_AUTO_REMEDIATE` | `0` | Nenhuma autorização automática; incidentes seguem para revisão humana. |
| `NOID_SLACK_ENABLED` | `0` | Nenhuma notificação externa. |
| `NOID_DATABASE_URL` | `postgresql+psycopg://…` | PostgreSQL dedicado ao ensaio. |
| `NOID_ACCESS_JSON` | `{"site":…,"suricata":{…},"dhcp":{…},"operator":{…}}` | Um token distinto por papel (mín. 24 caracteres, sem espaços). Tokens **nunca** são registrados em logs, relatórios ou arquivos. |

Não definir `NOID_AUTO_REMEDIATE_DEVICE`/`NOID_AUTO_REMEDIATE_SIGNATURE`
neste ensaio: não há política de contenção autorizada.

### Ficha preenchível

Preencha antes de iniciar; anexe ao relatório.

| Campo | Valor |
|---|---|
| Responsável pelo ensaio | ______________________ |
| Aprovado por / em | ______________________ |
| Janela autorizada (início–fim, TZ) | ______________________ |
| Versão do código (SHA) | ______________________ |
| Site (`NOID_ACCESS_JSON.site`) | ______________________ |
| Segmento observado | ______________________ |
| Feeds habilitados (suricata / dhcp / flows) | ______________________ |
| Nomes dos papéis e detentores dos tokens (sem os tokens) | ______________________ |
| Alvo de teste (pseudônimo + IPv4) | ______________________ |
| Vizinho/controle (pseudônimo + IPv4) | ______________________ |
| Serviço de teste (IP + porta TCP) | ______________________ |
| Frequência e nº de sondagens | ______________________ |
| **Topologia (para aceite futuro da contenção)** | |
| Namespace / ponto de controle do firewall | ______________________ |
| IPv4 que o firewall vê para alvo e vizinho | ______________________ |
| NAT/proxy compartilhando IP observado? (sim/não — se sim, **interrompa**) | ______________________ |
| Interface/segmento efetivo, hook e prioridades do caminho | ______________________ |
| Ruleset relevante e precedências (anexar) | ______________________ |
| Tráfego passa pelo hook `input`? Destino local ao namespace? | ______________________ |
| TTL da regra previsto para a etapa de contenção | ______________________ |
| **Critérios de interrupção** (assinale os acordados) | ☐ vizinho falha ☐ identidade/porta divergente ☐ estado divergente das sondas ☐ alteração fora de escopo ☐ reversão incerta ☐ sem conectividade após reversão ☐ fim de janela ☐ mudança de topologia |

### Roteiro executável (laboratório local isolado)

O ensaio completo roda **exclusivamente** em laboratório local isolado:
rede Docker `--internal`, clientes e serviço descartáveis, PostgreSQL
descartável em volume dedicado, **sem firewall real**. Um comando:

```sh
sh scripts/test-observation-lab.sh
```

O harness provisiona tudo, gera tokens de papéis distintos em tempo de
execução (somente via ambiente, nunca em arquivo ou log) e verifica, em
ordem:

1. `GET /api/connector/state` → `simulated: true`,
   `containment_paused: true`, `state: []` (estado vazio).
2. Autenticação por papel: sem token → `401`; token de papel errado com
   **payload válido** → exatamente `403` (nunca `422` de validação) em
   ambas as direções (dhcp↔suricata, dhcp→operador).
3. Ingestão DHCP autenticada → `201`; reenvio idêntico → `200 duplicate`.
4. Alerta sintético autenticado (`POST /api/events/suricata`) → `201`
   com `event_id`; `GET /api/events/{id}` → `processed` com `incident_id`.
5. Correlação evidenciada: `GET /api/incidents/{id}` mostra o alerta
   resolvido ao ativo do lease (`cam-obs-01`), `needs_review=false`,
   `evidence` com a observação, **`actions: []`** — nenhuma contenção.
6. Trilha: `GET /api/audit` contém `containment_paused`,
   `dhcp_binding_ingested`, `incident_opened` e **nenhum** evento de
   aprovação/contenção/reversão.
7. Ausência de contenção: `state` vazio antes e depois de
   `POST /api/reconcile` (que deve retornar `200`), com o incidente
   revalidado sem `actions`/`action_events` e a trilha sem eventos de
   aprovação/contenção/reversão.
8. Conectividade estável: sockets TCP persistentes de **ambos** os
   clientes trocam dados antes, durante e depois no mesmo socket; 10
   sondas numeradas sem perda.

Saída de evidências (linhas `E<n>`), sanitizada — sem tokens, clientes
por pseudônimo/IP de laboratório:

```
E00 code=<sha> harness=observation connector=sim pause=1 auto_remediate=0 slack=0
E01 postgres=up dedicated=1
E02 baseline target=… neighbor=… service=…:8080 both_reachable=1
E03 sockets target+neighbor established first_exchange=ok
E10 connector/state simulated=true containment_paused=true state=[]
E11 auth no_token=401 cross_role=403 valid_payloads
E12 dhcp authenticated=201 duplicate=200
E13 alert ingested event_id=1
E14 event processed incident_id=1
E15 correlation asset=cam-obs-01 incident=1 actions=0 evidence=1
E16 audit containment_paused+dhcp_binding_ingested+incident_opened present=3rows
E17 reconcile=200 state=[] actions=0 action_events=0 no containment audit events
E20 during-observation both clients reused original sockets
E21 stability probes=10 lost=0 sockets_unchanged=1
E22 PASS observation trial: ingestion+correlation proven, zero containment, connectivity stable
```

**Limpeza**: automática via trap — remove containers, rede, imagem,
volume do PostgreSQL e diretório temporário, inclusive em falha ou
interrupção. Ao final não resta nada do ensaio no host.

### Aceite do ensaio de observação

Passa quando: ingestão e identidade comprovadas (DHCP + alerta
autenticados, correlação no segmento com ativo resolvido), trilha
completa, **nenhuma** ação de contenção registrada e conectividade dos
dois clientes estável do início ao fim. Qualquer divergência →
interrompa e registre o estado observado antes de retomar.

### Pendências do operador do cliente

**Obrigatórias para o ensaio de observação** (bloqueiam o início):

- Autorizar os **feeds** (suricata e DHCP) com tokens por papel e o site
  correto; confirmar quem detém cada token (sem registrar os valores).
- Definir **janela, segmento e alvo** autorizados para a observação.
- Confirmar o **caminho do tráfego** alvo→serviço com sondas autorizadas
  e registrar o baseline TCP dos dois clientes.
- Prover **instância e PostgreSQL dedicados** e concordar com os
  critérios de interrupção da ficha.

**Somente para habilitar a contenção** (critérios da etapa seguinte;
**não bloqueiam** a observação com conector simulado):

- Identificar e autorizar o **ponto de controle** (host/appliance onde o
  firewall dedicado viveria) e confirmar acesso de leitura ao ruleset.
- Confirmar o **IP que o firewall vê** para alvo e vizinho; se NAT ou
  proxy compartilhar o IP observado, o recorte atual (IPv4 de origem em
  uma porta) conteria os dois — **interromper a preparação da
  contenção**.
- Preencher os **campos de topologia** da ficha: namespace, interface/
  segmento efetivo, hook, prioridades, regras e precedências do caminho;
  confirmar que o tráfego passa pelo hook `input` e que o destino é
  local ao namespace.
- Confirmar que um operador tem acesso à **reversão autenticada**.
- Aprovar explicitamente o comportamento atual: ação `pending` pode
  executar no reinício do worker.
- Escolher o conector da etapa de contenção (`nftables` nativo ou
  appliance — OPNsense segue candidato, não validado).
- Aprovar a política pré-autorizada (um dispositivo, uma assinatura, um
  site, TTL) **somente** para a etapa de contenção.

---

## Ensaios seguintes — Contenção em laboratório isolado

Conteúdo validado do runbook de contenção. Executar no laboratório; no
cliente, só após a etapa de contenção ser autorizada e a ficha de
topologia confirmada.

### Escopo validado

O que o teste de laboratório já demonstrou — as afirmações deste runbook se
limitam a isso:

- Bloqueio de **IPv4 de entrada** em **uma porta TCP** dedicada do host de
  laboratório, via conector nftables nativo (tabela `inet noid_lab`, conjunto
  `blocked_v4` com timeout, cadeia `ingress` em `input` com `tcp reset`).
- Sob rejeição TCP: o socket **ativo** do alvo recebeu reset e ficou
  inutilizável; o socket **ocioso** não recebeu sinal e voltou a trafegar
  após a reversão; o **vizinho** respondeu antes, durante e depois.
- Recuperação do **worker** com **PostgreSQL + nftables** após interrupção:
  a ação persistida foi verificada pelo mesmo ID, sem segunda escrita no
  kernel — o elemento já existente foi reconhecido.
- Timeout no primeiro delete deixou a reversão `indeterminate` com a regra
  ainda ativa; uma segunda reversão autenticada removeu o elemento.
- Reversão autenticada que remove apenas elementos pertencentes ao Noid e
  confirma a restauração por uma nova conexão do alvo.

Não foram validados: IPv6, outros protocolos e portas, tráfego de saída,
NAT ou proxy que compartilhe o IP observado entre alvo e vizinho, firewalls
de appliance (OPNsense segue candidato) e qualquer efeito fora da rede de
laboratório. O **conector simulado** é o fallback — marcado na interface e
nos relatórios — e não atua sobre tráfego.

### Pré-requisitos

- Host Linux de laboratório com `nftables`, banco PostgreSQL dedicado
  (`NOID_DATABASE_URL`), rede privada e um único destino de teste
  autorizado. Clientes e serviço descartáveis na rede autorizada.
- Segmento e porta declarados e congelados para o piloto:
  `NOID_CONNECTOR=nftables`, `NOID_NFT_SEGMENT`, `NOID_NFT_PORT`.
- Tabela nftables dedicada provisionada: `noid_lab`/`blocked_v4`/`ingress`
  aceitando somente elementos do Noid — o conector recusa elementos sem
  dono e alvos fora do segmento, não-IPv4 ou sem validade. Registre o
  ruleset de entrada e suas precedências antes do ensaio: uma regra que
  aceite tráfego estabelecido antes da contenção muda o efeito observado.
- API autenticada por papel em `NOID_ACCESS_JSON`: tokens distintos para
  `suricata`, `dhcp` e `operator`. O feed DHCP autentica.
- Política pré-autorizada carregada por ambiente: `NOID_AUTO_REMEDIATE=1`,
  `NOID_AUTO_REMEDIATE_DEVICE`, `NOID_AUTO_REMEDIATE_SIGNATURE` — escopo de
  **um dispositivo, uma assinatura, um site**. Fora disso, o incidente
  segue para revisão humana.
- Ficha preenchida: responsável, janela autorizada, versão do código,
  namespace e ponto de controle, IPv4 esperados de alvo e controle, IP e
  porta do serviço, TTL da regra. **Interrompa a preparação** se o firewall
  enxergar alvo e vizinho pelo mesmo IP — o recorte bloqueia IPv4 de
  origem e conteria os dois.
- Antes do piloto, reproduzir o cenário no harness descartável com injeção
  de falha. No piloto, só alvos e janelas autorizados — nunca injetar
  falhas na infraestrutura do cliente.

### Papéis

| Papel | Responsabilidade |
|---|---|
| Sensor (`suricata`) | Envia eventos autenticados para `/api/events/suricata`. |
| Observador (`dhcp`) | Envia leases para `/api/device-observations/dhcp`. |
| Automação (`noid:auto-remediation`) | Avalia a política, autoriza e executa dentro do escopo. |
| Operador (`operator`) | Consulta estado, avalia revisões e executa reversões autenticadas. |
| Dono do piloto | Define segmento/porta, aprova a política e decide interromper. |
| Dono do ponto de controle | Confirma o ruleset e autoriza suspender o escopo dedicado. |

### Fila e estados persistidos

Quatro estados distintos — não os confunda ao parar, reiniciar ou auditar:

- **Evento em fila** — `GET /api/events/{id}` retorna `pending`, ainda sem
  incidente correlacionado. Nenhuma autorização existe.
- **Ação já autorizada** — o incidente existe e contém
  `kind=contain, status=pending`: a aprovação está persistida, a escrita
  no kernel pode ainda não ter ocorrido.
- **Regra ativa** — ação `applied`/`verified`. A presença do elemento
  precisa de consulta: `GET /api/connector/state` e/ou
  `nft get element inet noid_lab blocked_v4 { <ip> }`.
- **Resultado indeterminado** — `indeterminate`: a API não sabe dizer o
  estado da rede; exige consulta independente ao firewall e às sondas.

### Critérios para interromper a automação

**Pare e avalie** ao observar: bloqueio no vizinho; identidade ou porta
divergentes do aprovado; evidência em kernel divergente das sondas;
regra ou elemento fora do escopo dedicado; divergência banco/kernel sem
explicação; reversão incerta; ausência de conectividade após a reversão;
fim da janela do piloto ou mudança de topologia.

**Como parar.** `NOID_AUTO_REMEDIATE=0` sozinho **impede novas
autorizações — e só isso**: ações já autorizadas seguem elegíveis.
Revogar os tokens de ingestão também só corta novos eventos. Não há
endpoint de cancelamento de fila nem suspensão imediata de escritas —
a configuração é lida no processo; não conte com recarga a quente:

- Para impedir que **contenções pendentes gerem novos creates**, pare o
  serviço e reinicie com `NOID_PAUSE_CONTAINMENT=1`. Em pausa, o worker
  não executa `contain` pendente e a reconciliação manual respeita a
  mesma pausa.
- Uma **ação já autorizada** (`pending`) pode **executar no reinício**
  fora de pausa — o worker retoma pendências. Esse comportamento atual
  precisa ser aprovado explicitamente para o piloto.
- Uma **regra já aplicada permanece** na pausa: a pausa não desfaz
  contenção ativa. A **reversão manual autenticada** e a remoção por
  **expiração** continuam disponíveis durante a pausa.
- A reconciliação (`POST /api/reconcile`) continua ativa e pode reverter
  contenções expiradas; não resolve todo `indeterminate`.
- A API de reversão exige o serviço em execução — subi-lo também reativa
  o worker.

Para risco operacional imediato: **pare o processo** antes de qualquer
reinício, preserve banco e evidências, consulte o firewall e coordene com
o dono do ponto de controle a suspensão do escopo dedicado ou a reversão
direta da regra do Noid.

**Antes de reiniciar**, faça o inventário — nunca reinicie às cegas com
pendências: eventos `pending`, ações `pending`/`applied`/`verified`/
`indeterminate`, o estado real do kernel (`nft list table inet noid_lab`)
e o resultado das sondas de alvo e vizinho. Registre o estado observado
antes de retomar.

### Procedimento de reversão

1. Identifique o incidente e a ação ativa: `GET /api/incidents/{id}` e
   `GET /api/connector/state` com credencial `operator`.
2. Execute `POST /api/incidents/{id}/revert` com o token do operador.
3. **Verifique pelo estado do firewall**: resposta `status: reverted`,
   `GET /api/connector/state` sem o elemento do alvo e
   `nft list set inet noid_lab blocked_v4` **executado com sucesso** sem
   o IPv4 do alvo entre os elementos. Não use `nft get element` para
   provar ausência — ele falha tanto quando o elemento não existe
   quanto em erro de execução ou acesso; trate saída com erro como
   **inconclusivo** e repita a consulta ou escale ao dono do ponto de
   controle, nunca como confirmação.
4. **Verifique por uma nova conexão do alvo**: o cliente de prova abre
   conexão nova no serviço e recebe resposta. Não valide pelo socket que
   recebeu reset — ele permanece inutilizável; o socket ocioso, se houver,
   volta a trafegar.
5. Se a reversão retornar `indeterminate`, **consulte o estado antes de
   repetir** — a remoção pode ter acontecido apesar do timeout. Repita a
   reversão autenticada apenas quando houver elemento elegível ainda
   presente. Uma chamada sem contenção ou regra própria pode retornar
   `409`. Escale ao dono do ponto de controle se a reversão não confirmar.

### Medição

Registre separadamente **estado verificado pelo controle** e **efeito
observado pelo cliente**:

- **Alerta → bloqueio:** do `201` de `POST /api/events/suricata` até a
  primeira negação confirmada por uma sonda independente (regra presente
  no estado/kernel e efeito observado). Use relógio monotônico, sondas
  numeradas e frequência fixa — anote frequência e repetições ao relatar
  latência. Amostras de laboratório: subsegundo.
- **Reversão → restauração:** do `POST .../revert` até a primeira resposta
  de uma nova conexão do alvo. Amostras de laboratório: ~0,1 s.
- Falha de execução da própria sonda não conta como perda de acesso; a
  sonda do socket ativo pode destruí-lo — prefira sondagens independentes.
- Registrar também: tempo do alerta à decisão (triagem por regras vs.
  modelo, para medir o ganho incremental da IA) e bloqueios indevidos.

### Evidências a coletar

- IDs e timestamps: `event_id`, `incident_id`, ID da ação, `connector_rule_id`.
- Trilha de auditoria (`/api/audit`): autorização, avaliação da política,
  retorno do controle e reversão — quem, o quê, quando.
- Eventos por ação (`action_events`): registered → applied → verified →
  reverting → reverted, com timeouts e retries.
- Estado do conector (`/api/connector/state`) e saída de
  `nft list table inet noid_lab` antes e depois — com a propriedade do
  elemento (`comment` do owner `noid:action-N`) e a contagem de tentativas
  de escrita no kernel.
- Sondagens de alvo e vizinho com timestamps, identificando cada socket
  (ativo e ocioso) por pseudônimo e tupla TCP.
- Incidentes enviados para revisão (identidade ambígua, protegido, fora da
  política) e falsos bloqueios encontrados.
- Forma de desligamento: o que restou persistido por estado (fila,
  autorizada, ativa, indeterminada) e como cada item foi avaliado.
- Relatório sem credenciais: clientes e sockets identificados por
  pseudônimo, versão do código, site, segmento, porta, política, TTL,
  operador e janela.
