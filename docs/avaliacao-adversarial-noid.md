# Avaliação adversarial · Noid

Processo de réplica e tréplica (advogado × promotor) seguido de decisão de três juízes, com nota de corte em 7,0. Cada ciclo registra os argumentos, as notas e o que mudou na proposta.

## Ciclo 1

### Abertura da defesa (advogado)

- A dor é real e quantificada: US$ 11 mi pagos pela JBS, US$ 2,7 mi estimados pela Sony/Dyn, US$ 100 mi de impacto na MGM. Existe orçamento comprovado na categoria (Forescout US$ 336 mi de receita em 2019; Armis acima de US$ 300 mi ARR; Senado pagando ClearPass).
- O recorte é honesto: um segmento, um conector, aprovação humana em 100% das ações, ativos protegidos, identidade ambígua bloqueia execução. A RFC já declara hipóteses como hipóteses e limita o que o Noid promete cobrir.
- O diferencial não é "mais um quarentenador": é reduzir o tempo entre o alerta e a decisão justificada, usando a infraestrutura que o cliente já tem, com trilha de auditoria e reversão. Ferramentas atuais automatizam a ação, mas a reconstrução de identidade e contexto ainda consome o analista.
- A persona é concreta (analista de plantão em rede hospitalar com câmeras e impressoras sem agente) e a demo de 60 s é executável com eventos sintéticos.

### Réplica do promotor

1. **A base de evidências não sustenta o wedge.** Dos seis incidentes do apêndice, só Sony/Dyn e o episódio de água se encaixam em telemetria de rede local — e o segundo é OT, fora do escopo. JBS, MGM e Johnson Controls são ransomware/credencial na camada de TI ou nuvem: não geram o sinal que o Noid observa. Verkada é comprometimento da plataforma do fornecedor. O pitch usa US$ 100 mi de MGM para abrir e depois o próprio RFC admite que o Noid não atuaria ali. É argumento por analogia fraca.
2. **A lacuna comercial não está demonstrada.** FortiNDR+FortiNAC, Cisco ISE ANC e políticas de quarentena da Forescout já automatizam contenção. A RFC lista esses nomes e não mostra por que o Noid faria em minutos o que o stack instalado não faz. "Menos trabalho de triagem" é uma hipótese, não uma diferença.
3. **A IA é cosmética sem ablação.** A correlação é determinística; o modelo local só resume sinais e redige parecer. Um parser de regras produziria o mesmo resultado na demo. Para a trilha de IA do hackathon, isso é o ponto mais vulnerável: jurado cético pergunta "onde a IA é necessária?" e a resposta atual ("se falhar, o painel continua") admite que o sistema funciona sem ela.
4. **Superfície de ataque do próprio agente.** O Noid ingere telemetria não confiável (EVE JSON, hostnames, DNS) e a entrega ao LLM. Sem sanitização explícita, um atacante que controla um dispositivo da rede pode plantar strings em alertas para influenciar o parecer. O esquema validado protege a saída, mas o prompt injection na entrada não está endereçado.
5. **Responsabilidade na persona escolhida.** Rede hospitalar: isolar um dispositivo errado pode afetar equipamento clínico ou serviço essencial. A aprovação humana mitiga, mas o operador às 2h da manhã tem viés de automação — ele aprova o que o agente montou. LGPD: a linha do tempo com evidências e a exportação para boletim de ocorrência precisam de base legal e retenção definidas; a RFC remete à ANPD só para incidente de segurança, não para o tratamento de dados do próprio produto.
6. **Gargalo humano anula a tese de velocidade.** Se toda ação exige aprovação e a persona é plantão noturno, o tempo salvo é o da investigação, não o da resposta. Sem autonomia, o Noid é um runbook com LLM — e runbooks já existem (TheHive+Cortex, Shuffle, Wazuh).
7. **Demo frágil no ponto decisivo.** O roteiro depende de "conector simulado" como cenário principal na documentação do guia. Jurado de segurança pergunta na hora: o bloqueio é real? Se for simulado, o wow é uma interface.

### Decisão — três juízes

| Juiz | Nota | Justificativa |
|---|---|---|
| J1 · Problema e mercado | 6,0 | Dor e orçamento comprovados, mas a fatia "lacuna entre detecção e contenção" não está isolada dos incumbentes; a persona hospitalar adiciona risco regulatório não precificado. |
| J2 · Arquitetura e IA | 7,0 | Desenho de estado, idempotência, reconciliação e reversão é maduro e raro em projeto de hackathon. Perde ponto porque a contribuição da IA não é mensurável nem defendida contra entrada adversária. |
| J3 · Demo e execução | 6,5 | Roteiro de 60 s é claro, mas o conector simulado como caminho principal e o baseline manual encenado enfraquecem a prova. Executável, porém mediano. |

**Média: 6,5 → abaixo de 7,0. Refinar.**

### Refinamento aplicado (desenvolvimento + navalha de Ockham)

**Desenvolvimento:**

1. **Wedge honesto e estreito.** Reposicionar: o Noid cobre o dispositivo comprometido *dentro* da rede do cliente — recrutamento e C2 estilo Mirai/BADBOX, beaconing, exfiltração de saída anômala. Declarar explicitamente o que fica fora: abuso de credencial em nuvem, comprometimento de plataforma de fornecedor (MGM, Verkada), OT/ICS. Isso converte a fraqueza 1 em critério de escopo e torna a evidência (Dyn, BADBOX, XLab Vo1d) diretamente relevante.
2. **IA com ablação e defesa de entrada.** A métrica central passa a ser: tempo até *decisão justificada* com e sem o parecer da IA, sobre os mesmos eventos. Se a IA não agregar, a demo o mostra — honestidade que o próprio guia já prega. Adicionar sanitização/rotulagem de evidências como dados não confiáveis e proibir que o modelo produza ação sem validação de esquema (já existe; tornar explícito contra prompt injection).
3. **Demo com efeito real.** Caminho principal vira OPNsense real em rede isolada (o RFC já prevê); conector simulado só como reserva técnica. Medir bloqueio do alvo, continuidade do vizinho e retorno após reversão com tráfego de verdade.

**Navalha de Ockham (cortes):**

- Remover Cisco ISE, PacketFence e CrabTrap do núcleo da proposta — viram uma linha de "avaliação futura", não integrações do piloto.
- Remover Zeek do piloto (já era "se houver lacunas"; agora sai de vez).
- Cortar menções a múltiplos fabricantes, multi-site e "NAC como integração inicial" — o piloto é um segmento, um firewall, um tipo de alerta.
- Cortar a lista de "questões para o piloto" redundantes; manter só as três que mudam a decisão de compra.
- No pitch, trocar a abertura de MGM (caso que o produto não cobre) por um caso do wedge: dispositivo comprometido gerando tráfego de saída anômalo.

## Ciclo 2

### Réplica do promotor (sobre a v2)

1. O wedge ficou honesto, mas menor: "dispositivo comprometido gerando tráfego de saída anômalo" é exatamente o que Suricata+regra+script de firewall já faz há uma década. A defesa depende inteiramente de a ablação mostrar ganho real da IA — e se o ganho for só na redação do parecer, J2 derruba de novo.
2. "OPNsense real em rede isolada" resolve a demo, mas cria dependência de infra no dia do hackathon — se o firewall falhar, não há plano B além do simulado, que volta a ser o elo fraco.
3. A persona hospitalar continua no guia de respostas; o wedge de tráfego de saída é mais natural em rede corporativa/comercial. Inconsistência de posicionamento.
4. Anti-prompt-injection descrito em uma frase ainda é vago: quem sanitiza, com que regra, e como se prova na demo?

### Tréplica da defesa (sobre a v2)

1. Correto que Suricata+script cobre o caso feliz. O Noid cobre o caso real: identidade ambígua (IP reutilizado entre DHCP leases), múltiplos sinais conflitantes, necessidade de evidência para o operador justificar a ação, e medição do tempo total. A ablação mede exatamente isso — se o parecer da IA não reduzir o tempo até decisão justificada, a proposta encolhe sozinha e honestamente.
2. Risco de infra é real e assumido: OPNsense em VM local sobe em minutos; o simulado permanece como reserva, mas o roteiro ensaia o real primeiro. Demo de 60 s não depende de WAN.
3. Persona ajustada: o guia passa a falar em "rede com unidades e muitos dispositivos sem agente", com hospital como exemplo — coerente com o wedge.
4. Sanitização concreta: todo campo de telemetria entra no contexto do modelo rotulado como `untrusted_evidence`, o modelo só pode citar IDs de observação retornados pelo backend (referências verificáveis, já previsto), e o esquema de saída não tem campo de ação — ação só nasce de template aprovado pelo operador. Isso é verificável na demo: tentar induzir o modelo com string maliciosa no hostname e mostrar que a ação não muda.

### Decisão final — três juízes

| Juiz | Nota | Justificativa |
|---|---|---|
| J1 · Problema e mercado | 7,5 | Wedge estreito e honesto, evidência diretamente relevante (Dyn, BADBOX, Vo1d), métrica de piloto clara. Resta a pergunta de mercado sobre incumbentes, mas o escopo piloto→produto ficou defensável. |
| J2 · Arquitetura e IA | 8,0 | Ablação definida, IA isolada como valor mensurável, saída sem campo de ação, evidência rotulada como não confiável, estados de execução maduros. |
| J3 · Demo e execução | 7,5 | Firewall real como caminho principal com simulado de reserva, roteiro de 60 s preservado, critério de sucesso mensurável (tempo, vizinho, reversão). |

**Média: 7,7 → aprovada. Ciclo encerrado.**

## O que mudou na proposta (resumo executivo)

- Posição: "contenção rápida e auditável de dispositivos comprometidos dentro da rede do cliente", não "resposta a incidentes" em geral.
- Escopo de evidência: só casos de tráfego de saída anômalo; casos de nuvem/credencial declarados fora.
- IA: valor medido por ablação; prompt injection tratado por rotulagem + esquema sem ação.
- Demo: OPNsense real primeiro, simulado só reserva.
- Cortes: ISE, PacketFence, CrabTrap, Zeek e multi-fabricante saem do núcleo.
