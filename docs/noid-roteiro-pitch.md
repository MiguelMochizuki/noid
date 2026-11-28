# Pitch do Noid · Trilha Segurança

## Abertura · 25 segundos

> São duas da manhã. A equipe de segurança de uma rede com várias unidades recebe um alerta sobre um IP. É uma câmera? É um equipamento de outra unidade? Dá para isolar sem interromper um serviço? Enquanto o analista cruza essas informações, o dispositivo continua conectado e enviando dados. O Noid é um agente autônomo de resposta defensiva que começa essa investigação assim que o alerta chega e executa a contenção assim que o operador autoriza.

## Caso real · 20 segundos

> Em 2016, câmeras e gravadores comprometidos foram usados em um ataque à Dyn, um provedor de DNS. O ataque afetou serviços como a PlayStation Network, e a Sony estimou **US$ 2,7 milhões em receita líquida perdida**. É o tamanho do dano que dispositivos comuns podem causar quando são cooptados.

[Departamento de Justiça dos EUA](https://www.justice.gov/usao-nh/pr/individual-pleads-guilty-participating-internet-things-cyberattack-2016).

## Demo ao vivo · 60 segundos

| Tempo | O que mostrar | O que falar |
|---|---|---|
| **0–15 s** | Dispare um alerta sintético. O incidente aparece com a câmera identificada. | “O alerta chega com um IP. O Noid inicia a investigação sozinho e cruza horário, segmento e registros de rede para localizar a câmera.” |
| **15–30 s** | Abra o parecer da IA e clique nas evidências. | “A IA compara o alerta com o histórico da câmera, explica o que mudou e mostra a evidência que sustenta a recomendação de quarentena.” |
| **30–45 s** | Aprove a contenção. Mostre o estado da câmera e o de um segundo dispositivo. | “Eu aprovo. O Noid aplica a quarentena no firewall e verifica o estado. A câmera vizinha segue com o estado normal.” |
| **45–60 s** | Reverta a ação e mostre a linha do tempo. | “Agora eu peço a reversão. O agente libera a câmera e registra quem aprovou, qual evidência orientou a decisão e o resultado de cada ação.” |

## Pós-incidente · 30 segundos

No checkout do Noid, com a `.venv` instalada e o Devin CLI autenticado, inicie o servidor local. [Instalação no runbook](demo-pos-incidente.md).

```sh
env -u NOID_ACCESS_JSON \
  NOID_CONNECTOR=sim NOID_POST_INCIDENT_DEMO=1 \
  NOID_DEMO_REHEARSAL=fixtures/gateway-defaults/rehearsal.json \
  NOID_DATABASE_URL=sqlite:////tmp/noid-hackathon-retry-demo.sqlite3 \
  NOID_DEVIN_BIN="$PWD/scripts/demo-devin-retry.sh" \
  .venv/bin/noid serve --port 8092
```

Abra a [demo pós-incidente](http://127.0.0.1:8092/demo/post-incident) e deixe o [HTML da captura do ensaio](noid-demo-pos-incidente-fallback.html) aberto em outra aba a partir do arquivo local. Antes de começar a contar, clique em **Reproduzir incidente** e **Preparar correção com Devin** para deixar a rejeição em tela. A rejeição é induzida. Com o serviço disponível, o Jev e a nova tentativa do Devin rodam ao vivo.

| Tempo | O que mostrar | O que falar |
|---|---|---|
| **0–5 s** | Aponte **Patch rejeitado** e o campo fora do escopo no diff. | “O teste passou, mas o patch mexeu em outro campo. O Noid bloqueou.” |
| **5–10 s** | Se aparecer **Parecer do Simple Jev**, mostre-o e clique em **Tentar novamente com Devin**. | “O Jev viu diagnóstico inesperado no tráfego. O Devin recebe esse parecer junto com o motivo da rejeição.” |
| **10–25 s** | Mostre a nova tentativa em andamento. Assim que sair **Patch aceito**, aponte o novo diff. | “O Noid repete os mesmos critérios de aceite. O patch só passa se o teste aprovar e os demais campos forem preservados.” |
| **25–30 s** | Mostre o diff correto e **FAIL** antes, **OK** depois. Se ainda não houver resultado, abra a captura do ensaio. | “O diagnóstico agora vem desligado, e o perfil de fábrica foi preservado.” |

Se aparecer **Replay da demo**, abra a captura offline imediatamente. Use a mesma captura se o parecer ao vivo não aparecer até **10 s** ou o aceite não aparecer até **25 s**. Diga “Este é o resultado do ensaio anterior.” Mostre o parecer na primeira coluna e o diff aceito e os testes na segunda. O arquivo abre offline.

## Fechamento · 10 segundos

> O Noid encurta o caminho entre o primeiro alerta e uma ação que a equipe consegue justificar, verificar e reverter. No piloto, vamos medir quanto tempo isso economiza em relação à triagem manual.
