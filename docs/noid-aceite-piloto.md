# Noid · Plano de aceite do piloto

Referência do ensaio: `main` em `32dd5a8` (PR #17 integrado). O laboratório usa PostgreSQL dedicado e nftables em rede Docker isolada. O aceite no cliente depende de identificar e autorizar o ponto de controle, o caminho do tráfego e os dispositivos de teste.

## Primeiro ensaio em modo observação

Use uma instância nova, PostgreSQL dedicado, credenciais próprias e `NOID_CONNECTOR=sim`, `NOID_AUTO_REMEDIATE=0`, `NOID_PAUSE_CONTAINMENT=1` e `NOID_SLACK_ENABLED=0`. Confirme com o token de operador que `GET /api/connector/state` informa `simulated: true`, `containment_paused: true` e nenhuma regra. Valide a ingestão autenticada de DHCP e de alertas, a correlação no segmento e a publicação do incidente. Registre o baseline TCP de alvo e vizinho com sondas autorizadas. O operador de rede pode conferir o caminho e o ruleset em leitura. O ensaio passa quando a ingestão e a identidade ficam comprovadas, a ação de contenção está ausente e a conectividade permanece estável.

Os ensaios a seguir exercitam contenção real. Execute-os no laboratório ou após autorização específica para a etapa de contenção no piloto.

## Conexões TCP no ponto de controle

### Entrada e preparação

Preencha a ficha antes do ensaio com o responsável, janela autorizada, versão do Noid, namespace e ponto de controle, interface ou segmento efetivo, IPv4 de origem esperados no firewall para alvo e controle, IP e porta TCP do serviço de teste e TTL da regra. Confirme se NAT ou proxy compartilha o IP observado. Interrompa a preparação se o firewall enxergar alvo e vizinho pelo mesmo IP, pois o recorte atual bloqueia IPv4 de origem em uma porta de entrada.

Use clientes e serviço descartáveis na rede autorizada. Confira com o operador que a política é pré-autorizada apenas para o ativo e a assinatura previstos, que o feed DHCP autentica e que um operador tem acesso à reversão. Confirme que o destino é local ao namespace do firewall e que o tráfego passa pelo hook `input`. O conector cobre IPv4 de origem em uma porta TCP local. O segmento é um escopo lógico e a regra não restringe por interface ou IP de destino. Tráfego encaminhado e impacto colateral em outros serviços na mesma porta ficam fora do aceite. Registre rota, hook, prioridades e regras relevantes do caminho. Use as sondas para comprovar o efeito sobre tráfego estabelecido. O teste Docker isolado do PR #7 é referência. O inventário local consultado não identificou a topologia de um piloto de cliente.

### Ensaio

| Fase | Alvo ativo | Alvo ocioso | Vizinho | Nova conexão do alvo |
|---|---|---|---|---|
| Antes | Estabeleça um socket IPv4, faça duas trocas válidas e registre a identidade do socket e sua porta local. | Faça o mesmo com um segundo socket. | Faça o mesmo num cliente de controle. | Registre um acesso inicial bem-sucedido ao serviço. |
| Durante | Quando o Noid publicar aplicação verificada e o elemento constar no kernel, tente trafegar no socket original. Capture êxito, reset, recusa ou timeout com erro exato. Não reconecte. | Mantenha o socket conectado sem enviar dados de aplicação. Registre apenas se ele sinalizar fechamento. | Faça uma troca no socket original e registre o resultado. | Tente conexão nova no serviço e registre o resultado. |
| Após reversão | No mesmo socket, confirme se segue inutilizável caso tenha recebido reset. | Tente uma troca no socket original para verificar se a sessão sobreviveu. | Faça outra troca no socket original. | Abra outra conexão e confirme resposta do serviço. |

Use sondas com socket bruto e protocolo persistente, como HTTP/1.1 sem reconexão automática. Identifique cada socket antes e depois pelo mesmo objeto e pela tupla TCP. Para sustentar uma medida de tempo, use sondagens independentes e numeradas com frequência fixa, pois a sonda do socket ativo pode destruí-lo. Não conte falha de execução da própria sonda como perda de acesso. Use um orquestrador com relógio monotônico para marcar envio e resposta HTTP do alerta e da reversão, primeira negação confirmada e primeiro sucesso após reversão. Registre separadamente estado verificado pelo controle e efeito observado pelo cliente. Registre a frequência das sondagens e a quantidade de repetições ao relatar latência.

Inicie o ciclo pelo envio autenticado do lease DHCP e do alerta sintético. Guarde `event_id`, `incident_id`, ID da ação e timestamps. Consulte o incidente e o estado do conector. Reverta com `POST /api/incidents/{id}/revert` usando a credencial de operador. Confirme `reverted`, ausência do elemento do alvo e prova de acesso. Compare o ruleset dedicado antes e depois e preserve a trilha da API. Redija o relatório sem credenciais e com os quatro clientes ou sockets identificados por pseudônimo.

### Aceite e interrupção

- Aceite mínimo. O alvo perde acesso no caminho coberto, o vizinho responde antes, durante e depois, e uma nova conexão do alvo funciona após a reversão. A regra e autoria são confirmadas em auditoria. No laboratório com rejeição TCP, o socket ativo resetado ficou inutilizável. O ocioso reutilizou o socket após a reversão. Registre divergências da topologia. Se a política requer interromper sessões ativas e o socket ativo ainda trafegar, interrompa a habilitação.
- Pare se o vizinho falhar, a identidade ou a porta estiverem erradas, a evidência em kernel divergir das sondas, houver alteração fora do escopo ou a reversão ficar incerta. Interrompa novas autorizações conforme o runbook, confira pendências e execute a reversão autenticada das contenções aplicáveis. Escale ao responsável pelo firewall se a reversão não for confirmada. Registre o estado observado antes de retomar.
- O reset é efeito observado quando um pacote trafega durante a contenção. Uma conexão ociosa pode não receber sinal espontâneo e voltar a trafegar depois. Valide no ponto de controle do piloto antes de estender resultados para outros segmentos ou para tráfego de saída.

## Fila e ações persistidas

### Limite da execução

Use um namespace Linux descartável, banco PostgreSQL dedicado, rede privada e um único destino de teste autorizado. Use uma instância e credenciais próprias. Registre versão do código, site, segmento, porta, política, TTL, operador e janela. Confirme acesso ao serviço a partir do alvo e do vizinho. Faça primeiro a reprodução com injeção de falha no laboratório. No piloto, use apenas alvos e janelas autorizados, sem injetar falhas na infraestrutura de cliente.

Separe **evento em fila** (`GET /api/events/{id}` retorna `pending`, sem incidente correlacionado), **ação pendente** (incidente existe e contém `kind=contain,status=pending`), **ação ativa** (`applied`/`verified`, presença do elemento precisa de consulta) e **resultado indeterminado** (estado da rede precisa de consulta independente). Colete `GET /api/incidents/{id}`, `GET /api/connector/state`, `GET /api/audit`, a propriedade do elemento nftables e as sondagens de tráfego do alvo e do vizinho. Evite registrar tokens.

### Cenários de teste

| ID | Preparação e ação | Resultado esperado |
|---|---|---|
| A — Evento em fila | No harness descartável, persista um alerta e pare antes da avaliação da política. Confirme o evento ainda pendente e sem ação. Reinicie com `NOID_AUTO_REMEDIATE=0` e envie também um alerta novo que corresponderia à política habilitada. | Os dois eventos são processados e abrem ou atualizam incidentes. Nenhuma nova autorização automática, ação de contenção ou regra de kernel aparece. |
| B — Ação autorizada e ainda não aplicada | No harness, pause após a autorização persistida e antes da primeira escrita nft. Registre ação `pending`, TTL válido, identidade DHCP válida e set sem o alvo. Reinicie com `NOID_PAUSE_CONTAINMENT=1` e solicite uma reconciliação manual. Depois, reinicie com a pausa desativada enquanto o TTL e a identidade seguem válidos. | Em pausa, a ação conserva o ID e o estado `pending`, com zero operações de criação. Na retomada, a mesma ação é verificada com uma única criação. O alvo perde acesso e o vizinho continua acessível. |
| C — Ação ativa e recuperação de escrita | Com ação já verificada, reinicie em pausa mantendo namespace e banco. Repita no harness com crash após a escrita nft e antes do commit. | A regra ativa permanece até reversão ou expiração. No cenário de crash, a ação pendente existente é verificada sem nova criação; o alvo permanece bloqueado e o vizinho acessível. Revise o ID do incidente antes de acionar reversão autenticada, confira `reverted`, ausência do elemento e retorno do acesso. |
| D — Resultado indeterminado | Injete timeout nas tentativas em laboratório. Em uma variante, todas as aplicações falham antes da escrita. Em outra, o primeiro delete falha com a regra ainda ativa. Observe estado API, kernel e tráfego e repita a reversão só quando houver elemento elegível. | Sem elemento após esgotar tentativas, a contenção fica `indeterminate`, nenhum retry automático extra ocorre e os dois clientes seguem acessíveis. A reversão pode retornar 409 quando não existe contenção ou regra própria. Com a regra ainda ativa após a primeira reversão, o vizinho segue acessível, e uma segunda reversão autenticada pode remover a regra e restaurar o alvo. `POST /api/reconcile` não resolve automaticamente todo estado indeterminado. |
| E — Expiração e revalidação | No harness, prepare ação pendente com aprovação expirada ou lease reassociado. Em execução separada, deixe vencer uma contenção ativa e observe o estado. | Sem elemento próprio, a ação pode continuar `pending` durante a pausa. Ao retomar, a revalidação bloqueia a ação expirada ou reassociada, preservando o acesso do novo ocupante. Se uma regra da própria ação sobreviveu a uma interrupção, a reconciliação tenta removê-la. Na contenção ativa, valide ausência do elemento após TTL do kernel e reversão/reabertura na trilha quando a reconciliação confirmar o estado. |

### Decisão de operação

- `NOID_PAUSE_CONTAINMENT=1` bloqueia novas contenções, inclusive as já autorizadas e ainda sem regra no firewall. O serviço lê essa configuração no processo. Em operação, pare a instância e reinicie com a variável configurada. Confira a fila e o firewall durante a transição.
- A reversão manual autenticada e a remoção por expiração continuam disponíveis durante a pausa. `NOID_AUTO_REMEDIATE=0` desabilita novas autorizações automáticas. Use a variável de pausa para suspender também a execução de contenções pendentes.
- Aborte ao observar bloqueio no vizinho, mudança de identidade, regra fora do escopo, divergência banco/kernel sem explicação ou ausência de conectividade após reversão. Registre o resultado por cenário, inclusive contagens de regras e tentativas e horários de interrupção, retorno do serviço e restabelecimento de tráfego.

## Evidência de laboratório em `32dd5a8`

Os três comandos usam `sh scripts/test-nft-lab.sh` em uma rede Docker interna, com PostgreSQL e o conector nftables nativo. O serviço recebe tráfego IPv4 na porta TCP 8080.

| Variável do ensaio | Resultado |
|---|---|
| `NOID_TEST_POSTGRES_RECOVERY=1` | O socket ativo do alvo recebeu TCP RST e permaneceu encerrado. O socket ocioso foi reutilizado após a reversão. O vizinho manteve o mesmo socket. Novas conexões do alvo falharam durante a contenção e voltaram após a reversão. |
| `NOID_TEST_POSTGRES_SAFE_PAUSE=1` | A ação ficou pendente durante a pausa, inclusive após reconciliação manual, com zero criações. A retomada executou o mesmo ID com uma criação. A reversão autenticada funcionou durante uma segunda pausa. |
| `NOID_TEST_POSTGRES_PAUSE_AFTER_CREATE=1` | O reinício em pausa verificou o mesmo ID pela regra existente, com uma criação no total. A reversão autenticada restaurou o acesso e o vizinho manteve a conexão original. |

A liberação da contenção no piloto depende de confirmar o IP que o firewall vê para cada cliente, a precedência efetiva das regras e a capacidade do operador de pausar e reverter. Repita as sondas no caminho real com alvo e vizinho autorizados, primeiro em observação. Injeções de falha ficam no laboratório.
