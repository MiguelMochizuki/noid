# Demo pós-incidente

O cenário usa um gateway sintético com o diagnóstico ligado no perfil de fábrica. O Noid verifica a contenção em um conector simulado. O Devin prepara o patch ao vivo em uma cópia temporária da configuração. O Simple Jev classifica o fluxo em paralelo e o parecer fica disponível para a revisão se o patch for rejeitado.

Use um ambiente local de laboratório, com banco SQLite separado e o Devin CLI autenticado no PATH. O comando abaixo remove `NOID_ACCESS_JSON` apenas do processo da demo, mesmo que a variável esteja exportada no shell.

```sh
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'
env -u NOID_ACCESS_JSON NOID_CONNECTOR=sim NOID_POST_INCIDENT_DEMO=1 \
NOID_DEMO_REHEARSAL=fixtures/gateway-defaults/rehearsal.json \
NOID_DATABASE_URL=sqlite:////tmp/noid-post-incident-panel.sqlite3 \
.venv/bin/noid serve --port 8078
```

Abra <http://127.0.0.1:8078/demo/post-incident>. A demo usa o servidor local do Noid e uma execução do Devin por vez.

1. Clique em **Reproduzir incidente**. O Noid verifica o filtro simulado para os gateways 17 e 18.
2. Expanda **Ver contexto enviado ao Devin** e clique em **Preparar correção com Devin**. O Devin e o Jev iniciam em paralelo. O Devin recebe só o contexto fixo do gateway.
3. Abra o **PR de correção no GitHub** e os resultados do ensaio anterior enquanto o Devin trabalha. O [PR #13](https://github.com/MiguelMochizuki/noid/pull/13) já foi integrado e registra a reprodução da falha e a correção.
4. O aceite roda o teste confiável em um diretório separado e exige que apenas o padrão de diagnóstico mude. Se passar, o painel mostra **Patch aceito**, o diff e a saída real do teste antes e depois. Se falhar, mostra **Patch rejeitado**, o motivo, o diff e o parecer do Jev ou o replay identificado. O parecer pode chegar depois da rejeição.
5. Quando o parecer estiver disponível, clique em **Tentar novamente com Devin**. O Devin recebe o diff rejeitado, o motivo e o parecer, e refaz o patch a partir da configuração original. O Noid repete o mesmo aceite antes de marcar o patch como aceito.

Use **Reiniciar demo** para ensaiar novamente. Cada acionamento usa uma cópia nova do perfil de fábrica original. O PR #13 representa o ensaio anterior. As execuções seguintes produzem evidência local para revisão.

Para ensaiar sem depender do classificador, inicie o servidor com `NOID_JEV_REPLAY=1`. O endpoint público funciona sem chave e aceita as opções `SIMPLE_JEV_URL` e `SIMPLE_JEV_MODEL` da integração existente. Quando configurada, `FEATHERLESS_API_KEY` fica no servidor e seleciona o endpoint de produção por padrão.
