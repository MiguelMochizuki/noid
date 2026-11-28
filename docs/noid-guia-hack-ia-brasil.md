# Noid · Respostas para o Hack IA Brasil

**Trilha Segurança · Nome de trabalho**

O Noid é um **agente autônomo de resposta defensiva**. Ele investiga alertas assim que chegam, identifica o dispositivo, reúne evidências e aciona a contenção pelo controle de rede quando a política autoriza. No piloto, o operador aprova a ação, e o Noid executa, verifica e reverte pelo conector simulado. A tese é que uma triagem mais rápida pode reduzir o tempo em que um dispositivo comprometido continua expondo dados ou ameaçando a operação.

## 1. Qual é o problema?

Uma rede hospitalar pode perder dados ou ter serviços interrompidos enquanto um dispositivo comprometido continua conectado.

## 2. Quem sente esse problema?

O analista de segurança de plantão de uma rede com várias unidades e muitos dispositivos sem agente, como câmeras e impressoras — hospital privado é um exemplo. Quando recebe um alerta sobre um desses dispositivos, ele precisa agir rápido e evitar a interrupção de um equipamento legítimo. Essa persona ainda precisa de entrevista. O comprador provável é o gestor de Segurança ou Infraestrutura da rede.

## 3. Como essa pessoa resolve isso hoje?

O analista consulta o alerta, procura o equipamento em registros como DHCP e inventário e usa o firewall ou o controle de acesso para restringi-lo. Ferramentas comerciais já automatizam parte desse fluxo. Queremos testar o cenário em que os registros estão espalhados e a equipe ainda precisa reconstruir manualmente a identidade, o contexto e a ação. [SANS](https://www.sans.org/research/detection-response-report), [Fortinet](https://docs.fortinet.com/document/fortindr/7.6.0/administration-guide/558865/enforcement-settings).

## 4. O que a demo vai mostrar?

| Tempo | O que o jurado vê |
|---|---|
| 0–15 s | Um alerta sintético chega com um IP e dispara a investigação automaticamente. O Noid cruza horário, segmento e DHCP para identificar a câmera. |
| 15–30 s | A IA relaciona o alerta ao histórico recente, explica por que o comportamento chama atenção, aponta as evidências e sugere uma ação. |
| 30–45 s | O operador aprova a restrição. O Noid aplica a regra no OPNsense real da rede isolada e confirma o novo estado da câmera. A segunda câmera mantém o estado normal. |
| 45–60 s | O operador reverte a restrição e vê a linha do tempo com evidência, aprovação, resultado e reversão. |

O fluxo roda ao vivo com eventos sintéticos sobre tráfego real na rede isolada. O conector simulado existe apenas como reserva se a infraestrutura falhar, e a interface identifica a simulação. Uma demo com firewall real exige medir o efeito em tráfego de uma rede isolada — é o caminho principal do piloto. O cenário de reserva mostra que um IP reutilizado ou ambíguo fica pendente de revisão.

## 5. O que fica fora?

O recorte é uma rede de laboratório, um tipo de alerta (dispositivo comprometido gerando tráfego de saída anômalo) e um conector (OPNsense). Ficam fora do dia a descoberta de redes inteiras, múltiplos fabricantes, bloqueio sem aprovação humana, intervenção em equipamento clínico, implantação em cliente e envio de boletim de ocorrência. Casos de abuso de credencial em nuvem e comprometimento de plataforma de fornecedor ficam fora do wedge por decisão — ver a [avaliação adversarial](avaliacao-adversarial-noid.md). A evidência fica disponível para revisão do operador.

## 6. Como a IA entra?

Usar um modelo local via Ollama. A correlação determinística identifica o ativo. A IA interpreta o conjunto de sinais, compara o evento com o comportamento recente, explicita o que ainda falta confirmar e devolve um parecer com referências verificáveis e ação sugerida. O operador usa esse parecer para decidir e o backend valida a política antes de executar. O valor da IA será avaliado comparando o tempo para chegar a uma decisão justificada com os mesmos eventos brutos e com a triagem assistida. Se a inferência falhar, o operador ainda recebe o alerta. [Ollama](https://docs.ollama.com/capabilities/structured-outputs).

## 7. Quem faz o quê?

- **Dados e backend.** Montar replay, normalizar alertas, resolver identidade e expor o incidente com suas evidências.
- **IA e produto.** Integrar Ollama, validar referências, preparar os dois cenários e testar a comparação com a triagem manual.
- **Painel e resposta.** Mostrar o incidente, implementar aprovação, conector e reversão, e registrar o estado observado.
- **Integração e pitch.** Combinar as interfaces logo no início, acompanhar a demo de ponta a ponta e ensaiar. Com três pessoas, este papel é compartilhado. Nomes ainda precisam ser atribuídos pelo time.

Planejar a primeira hora para fechar a fixture e os contratos, as quatro seguintes para integrar o caminho principal, uma para rodar os cenários e a última para ensaiar. O guia distingue preparação de implementação e reserva o início do código para o dia do evento. Confiram quando a sessão do Devin começou antes de incorporar o código à entrega. [Guia oficial](https://www.hackiabrasil.com/guia/ideia).

## Evidências para a conversa com mentores

- **Dano ligado a IoT.** Câmeras e gravadores comprometidos foram usados no ataque contra a Dyn, e a Sony estimou **US$ 2,7 milhões em receita líquida perdida**. O caso comprova o dano. Uma atuação do Noid dependeria de estar na rede onde o dispositivo comprometido pudesse ser observado e contido. [Departamento de Justiça dos EUA](https://www.justice.gov/usao-nh/pr/individual-pleads-guilty-participating-internet-things-cyberattack-2016).
- **Orçamento existente.** A Forescout declarou receita de licenças e assinaturas e o Senado registra pagamentos pelo ClearPass. Isso comprova gasto com a categoria. Um piloto pago é a prova ainda pendente para esta proposta. [Forescout na SEC](https://www.sec.gov/Archives/edgar/data/1145057/000114505720000002/forescout1231201910-k.htm), [Senado](https://www6g.senado.gov.br/transparencia/licitacoes-e-contratos/contratos/7822/pagamentos/).
- **Impacto a medir.** No hackathon, medir tempo do alerta à decisão e à contenção demonstrada, além de verificar o dispositivo vizinho. Num piloto, comparar o tempo que incidentes ficam sem contenção e o impacto operacional. A demo por si só ainda não mede perdas evitadas.

[Guia do participante](https://www.hackiabrasil.com/guia/ideia) · [RFC do Noid](rfc-noid.md) · [Pesquisa de mercado](validacao-mercado-seguranca-redes-iot.md)

[Roteiro do pitch com falas e demo de 60 segundos](noid-roteiro-pitch.md).
