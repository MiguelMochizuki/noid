# RFC · Noid

**Working name · Proposta para revisão · 28 de novembro de 2026**

O Noid é um **agente autônomo de resposta defensiva** para o dispositivo comprometido *dentro* da rede do cliente: recrutamento e C2 de IoT, beaconing e exfiltração de saída anômala. Um alerta dispara a investigação e a triagem. O agente identifica o dispositivo, reúne evidências e, quando autorizado, aciona o controle de rede, verifica o efeito e permite reverter a contenção. No piloto, o operador aprova cada ação de rede. A proposta é testar esse fluxo em uma rede de laboratório com dispositivos sem agente, como câmeras e impressoras, e medir quanto tempo ele poupa ao operador.

**Fora do wedge, por decisão:** abuso de credencial e comprometimento de plataforma em nuvem (MGM, Verkada), ransomware de TI e OT/ICS ficam fora do que o Noid promete cobrir — esses casos raramente deixam sinal na telemetria de rede local. A avaliação completa, com réplica, tréplica e notas, está em [avaliacao-adversarial-noid.md](avaliacao-adversarial-noid.md).

## A proposta em três minutos

Ataques geram resgate, indisponibilidade e vazamento. Câmeras e gravadores comprometidos foram usados no ataque à Dyn, e a Sony estimou **US$ 2,7 milhões em receita líquida perdida**. A JBS USA pagou **US$ 11 milhões** em resgate. Já há orçamento para esse tipo de controle: o Senado Federal publica pagamentos por ClearPass, e fornecedores como a Forescout registram vendas de licenças e assinaturas. Já há ferramentas que automatizam quarentena — a hipótese do Noid é encurtar a investigação e a contenção com a infraestrutura instalada, com a contribuição da IA medida por ablação. Os casos e as fontes estão no apêndice. [Validação de mercado](validacao-mercado-seguranca-redes-iot.md).

### Onde cada peça roda

```mermaid
flowchart LR
    subgraph Rede["Rede do cliente"]
        S["Sensor ou logs existentes"]
        D["DHCP e inventário"]
        F["Firewall ou controle de acesso"]
    end
    subgraph Noid["Noid · VM com acesso à rede de gestão"]
        N["Correlaciona e abre incidente"]
        L["Modelo local · explica a suspeita"]
        P["Valida política e aprovação"]
        E["Executor · aplica e verifica"]
        B[("PostgreSQL")]
    end
    S --> N
    D --> N
    N --> B
    N --> P --> E
    N -.->|"triagem assíncrona"| L
    L -.->|"recomendação"| N
    O["Operador"] -->|"aprova ou reverte"| P
    E --> F
    E -->|"estado observado"| B
```

Uma VPS só vê os logs que chegam até ela. Para observar tráfego interno, o sensor precisa receber uma cópia do tráfego do segmento ou consumir a telemetria de um equipamento que já o observa. A quarentena vale onde o controle consegue atuar. Bloquear no gateway restringe tráfego roteado por ele. Para comunicação direta na mesma VLAN, o controle pode estar no switch ou no Wi-Fi.

### O que acontece com um alerta

1. **Identificar.** O sensor aponta tráfego suspeito. O Noid cruza IP, horário e segmento com DHCP e inventário para localizar o ativo. Se duas identidades forem possíveis, a tela pede revisão.
2. **Investigar.** O modelo recebe um resumo dos sinais e devolve uma explicação com referências às evidências. O operador vê o que foi observado, a criticidade do ativo e a ação proposta.
3. **Conter.** O operador aprova uma restrição temporária. O Noid revalida a identidade, aplica a política pelo conector e registra a confirmação disponível. O operador pode reverter e verificar o resultado.

**Exemplo hipotético.** Uma câmera de laboratório passa a iniciar conexões incomuns. O Noid associa os eventos à câmera, mostra os destinos e a janela do alerta. Um operador aprova restringir o tráfego roteado dela. A câmera perde acesso ao destino de teste e a segunda câmera segue operando. Após a reversão, o acesso volta.

### O que aprovar para o primeiro piloto

- **Escopo.** Uma implantação por organização, um segmento de laboratório e um conector: OPNsense real em rede isolada como caminho principal do piloto, com conector simulado apenas como reserva. Suricata para eventos e PostgreSQL para persistência. Ollama para triagem e um painel para o operador.
- **Limite operacional.** Toda mudança de rede exige aprovação no piloto. Identidade ambígua e ativos protegidos impedem a execução. O modelo recebe contexto de leitura e suas sugestões passam por validação.
- **Critério de sucesso.** Comparar o tempo do alerta até a contenção verificada com o fluxo manual para os mesmos cenários. Mostrar bloqueio do alvo, continuidade de um vizinho e retorno após a reversão com tráfego real. Medir bloqueios indevidos e esforço do analista. Medir a contribuição da IA por ablação: repetir a triagem sem o modelo sobre os mesmos eventos e comparar o tempo até uma decisão justificada e a qualidade das evidências citadas.

## Detalhes de implementação

### Entradas e dados

| Registro | Campos mínimos e função |
|---|---|
| Observação | ID de origem, instante do evento e do recebimento, site, segmento, identificadores observados e referência à evidência. A origem mais o ID serve para deduplicar. |
| Ativo e endereço | ID interno, tipo e criticidade. Associação de IP e segmento com intervalo de validade, origem e confiança. DHCP é uma evidência. MAC e hostname são pistas adicionais. |
| Incidente | Ativo candidato, janela, IDs de evidência, prioridade, versão da regra e estado. Eventos semelhantes são agrupados pelo ativo, regra e janela. |
| Decisão e ação | Operador, política, identidade e escopo aprovados, validade, chave de idempotência, tentativas e resultado observado. Reversão referencia a ação original. |

O Suricata entrega alertas e fluxos em EVE JSON. Priorizar metadados. Usar fonte de DHCP do ambiente e inventário explícito no laboratório. Reter metadados e evidências conforme a política do cliente, com acesso por função e relógios sincronizados. [Suricata](https://docs.suricata.io/en/suricata-8.0.1/output/eve/eve-json-output.html).

### Do clique à verificação

```mermaid
sequenceDiagram
    participant U as Operador
    participant N as Noid
    participant C as Conector
    participant F as Controle de rede
    U->>N: Aprovar alvo, escopo e duração
    N->>N: Revalidar identidade e política
    alt Identidade atual e ação elegível
        N->>C: Executar ação registrada
        C->>F: Aplicar restrição autorizada
        C->>F: Consultar estado aplicado
        C-->>N: Retornar estado observado
        N-->>U: Exibir confirmação ou pendência
    else Vínculo mudou ou ativo protegido
        N-->>U: Pedir revisão
    end
    opt Reversão solicitada ou prazo expirado
        N->>C: Registrar e executar reversão
        C->>F: Remover a restrição do Noid
        C-->>N: Retornar estado observado
    end
```

- **Política.** A API do painel autentica o operador e exige permissão de aprovação. A aprovação vale para um alvo, um segmento, uma ação e um período. O conector usa credencial própria e uma política de firewall predefinida. Revalidar o vínculo antes de agir evita aplicar um bloqueio ao novo ocupante de um IP.
- **Falhas e repetição.** Persistir a aprovação e a ação pendente juntas. Processar uma ação por vez para o mesmo alvo. Em timeout, consultar o estado antes de repetir. O painel distingue pendente, aplicada, verificada, em reversão, revertida e indeterminada. Um reconciliador retoma pendências após reinício. Uma expiração só aparece como concluída após confirmação da reversão.
- **Verificação.** A leitura do controle confirma a regra aplicada. A verificação de tráfego confirma o efeito quando há teste disponível. Na demo, testar conexões novas e já abertas, acesso permitido do vizinho e retorno após reversão. Uma regra aplicada com efeito ainda desconhecido aparece como tal.
- **Inferência.** Modelo local recebe eventos selecionados como dados e responde com resumo, evidências e recomendação em esquema validado. Todo campo de telemetria entra no contexto rotulado como evidência não confiável: o modelo só pode citar IDs de observação devolvidos pelo backend, e o esquema de saída não contém campo de ação — a ação nasce apenas de template aprovado pelo operador. Isso limita prompt injection via hostname, DNS ou payload de alerta: uma string maliciosa na evidência pode influenciar o texto do parecer, mas não altera o conjunto de ações possíveis. Se indisponível, o painel continua exibindo os alertas para triagem humana. Tratar suspeita como hipótese até a confirmação operacional. [Ollama](https://docs.ollama.com/capabilities/structured-outputs).
- **Auditoria.** Registrar quem aprovou, o que a política autorizou, o retorno do controle e o efeito observado. Exportar a linha do tempo e as evidências para revisão humana, inclusive para eventual boletim de ocorrência. A comunicação à ANPD segue o fluxo do controlador. [ANPD](https://www.gov.br/anpd/pt-br/canais_atendimento/agente-de-tratamento/comunicado-de-incidente-de-seguranca-cis).

### Integrações e fases

| Decisão | Proposta |
|---|---|
| Controle de rede | OPNsense com política dedicada e segmentos roteados no laboratório. Em cliente, priorizar firewall ou controle de acesso já instalado. Cisco ISE, PacketFence e CrabTrap ficam como avaliação futura, fora do piloto. [OPNsense](https://docs.opnsense.org/manual/aliases.html). |
| Sequência de entrega | Primeiro, replay de eventos e correlação. Depois, teste de contenção e reversão em laboratório. Em cliente, iniciar em observação, comparar com incidentes tratados pela equipe e habilitar ações aprovadas só nos segmentos acordados. |

**Questões para o piloto.** Qual segmento e equipamento dão cobertura mensurável? Qual equipe aprova e reverte fora do horário comercial? Quais ativos ficam protegidos? Qual prazo de retenção e qual redução de tempo justificam contratação? O comportamento das sessões abertas e a cobertura da topologia ainda precisam de teste.

## Apêndice — seis incidentes reais e o alcance do Noid

Os cenários de detecção abaixo são hipóteses de arquitetura. O resultado dependeria da telemetria disponível, da posição do sensor e do intervalo entre o primeiro sinal observável e o dano.

### Sony e Dyn, 2016 — US$ 2,7 milhões em receita líquida perdida

Câmeras e gravadores comprometidos foram usados em uma rede de dispositivos que atacou a Dyn, um provedor de DNS. Serviços como o PlayStation Network ficaram indisponíveis ou intermitentes. A Sony estimou US$ 2,7 milhões em receita líquida perdida. [Departamento de Justiça dos EUA](https://www.justice.gov/usao-nh/pr/individual-pleads-guilty-participating-internet-things-cyberattack-2016).

**Onde o Noid poderia atuar.** Na rede que hospeda uma câmera cooptada, o sensor poderia atribuir ao dispositivo um aumento anormal de tráfego de saída e oferecer contenção local. Para a Sony, o impacto veio de um ataque distribuído contra um fornecedor externo. A mitigação da indisponibilidade dependeria de controles na infraestrutura atacada e de redundância do serviço.

### JBS USA, 2021 — US$ 11 milhões efetivamente pagos em resgate

A subsidiária americana da JBS confirmou o pagamento de US$ 11 milhões após um ataque que interrompeu operações. O valor divulgado corresponde ao resgate. As fontes citadas deixam em aberto o custo total da recuperação e o vetor inicial. [Comunicado da JBS](https://jbsfoodsgroup.com/articles/jbs-usa-cyberattack-media-statement-june-9), [cobertura da CBS](https://www.cbsnews.com/colorado/news/greeley-jbs-11-million-pay-cybercriminals-ransomware-revil-attack/).

**Onde o Noid poderia atuar.** Se o ataque gerasse conexões incomuns em um segmento monitorado, o Noid poderia associar esses sinais a estações ou servidores e apoiar a investigação e a contenção. A capacidade de intervir dependeria de observar o tráfego antes de o impacto se propagar.

### MGM Resorts, 2023 — US$ 100 milhões de impacto operacional estimado

A empresa estimou um impacto negativo de cerca de US$ 100 milhões no EBITDAR ajustado das operações regionais e de Las Vegas em setembro de 2023. O relatório também registra acesso indevido a dados de clientes. A Associated Press noticiou a interrupção de sistemas de hotéis e cassinos. [Comunicado à SEC](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm), [Associated Press](https://apnews.com/article/087726961b5366065b6231d1d223b4eb).

**Onde o Noid poderia atuar.** Diante de evidências de rede, a equipe poderia investigar ativos específicos e avaliar o efeito de isolá-los. Atividade confinada a uma conta ou serviço externo pode exigir logs de autenticação, auditoria do serviço e controles de identidade para identificar e interromper o acesso.

### Johnson Controls, 2023–24 — US$ 27 milhões em custos do incidente

A empresa relatou acesso indevido, exfiltração de dados e ransomware em sua infraestrutura interna de TI. A divulgação dos resultados anuais registrou US$ 27 milhões em custos do incidente no exercício fiscal de 2024. [Formulário 10-Q](https://investors.johnsoncontrols.com/~/media/Files/J/Johnson-Controls-IR/quarterly-reports/2024/fy2024-first-quarter-form-10-q-jci-plc.pdf), [resultados anuais](https://johnsoncontrols2025ir.q4web.com/news/news-details/2024/Johnson-Controls-Reports-Q4-and-FY24-Results-Initiates-FY25-Guidance-11-06-2024/default.aspx).

**Onde o Noid poderia atuar.** Fluxos para destinos incomuns ou transferências fora do padrão de um ativo poderiam ajudar a priorizar a análise. Em conexões criptografadas, os metadados de rede ajudam a localizar o fluxo. A confirmação de quais dados foram acessados ou transferidos depende de evidência dos sistemas envolvidos.

### Verkada, 2021 — acesso a mais de 150 mil câmeras ao vivo

Segundo a FTC, a invasão permitiu acessar transmissões ao vivo de mais de 150 mil câmeras de clientes, além de outras informações. O caso demonstra a escala da exposição. Os US$ 2,95 milhões divulgados pela FTC dizem respeito a práticas de e-mail comercial sob o CAN-SPAM Act. [FTC](https://www.ftc.gov/news-events/news/press-releases/2024/08/ftc-takes-action-against-security-camera-firm-verkada-over-charges-it-failed-secure-videos-other), [Axios](https://www.axios.com/2021/03/09/hackers-breach-verkada-security-cameras).

**Onde o Noid poderia atuar.** O sensor local pode identificar a câmera e o serviço externo com que ela se comunica. Se a invasão usar uma sessão ou ferramenta administrativa do fornecedor e o tráfego local continuar com a aparência usual, a evidência decisiva estará nos registros da plataforma. Isolar uma câmera pode interromper um fluxo local e afetar uma operação legítima.

### Instalações de água nos EUA, 2023 — comprometimento de controladores industriais

A CISA documentou ataques contra controladores usados em instalações de água e esgoto. Na Pensilvânia, uma autoridade de água passou a operar manualmente o equipamento afetado. O alerta conjunto descreve o impacto operacional sem apresentar uma perda financeira para esse episódio. [Alerta conjunto da CISA](https://www.cisa.gov/sites/default/files/2023-12/aa23-335a-irgc-affiliated-cyber-actors-exploit-plcs-in-multiple-sectors-1.pdf), [Associated Press](https://apnews.com/article/1c475f5d2ef3b5d52410c93bdeab3aad).

**Onde o Noid poderia atuar.** Com telemetria no trecho relevante da rede industrial, a equipe poderia localizar o controlador e receber um aviso sobre comunicação fora do padrão. A decisão de restringir o acesso a um ativo crítico dependeria da equipe responsável pela operação e do plano de contingência, pois a interrupção pode afetar um serviço essencial.

Para os casos residenciais, de contas e de plataformas de IoT, ver a [base ampliada de incidentes](base-incidentes-seguranca-iot.md).

[Respostas para a trilha Segurança do Hack IA Brasil](noid-guia-hack-ia-brasil.md).
