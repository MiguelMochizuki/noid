# Demo pós-incidente

O cenário usa um gateway sintético com o diagnóstico ligado no perfil de fábrica. O painel consulta o Simple Jev com um fluxo sintético do gateway e mostra a categoria e o escore retornados. Se a consulta falhar, o painel mostra o replay roteirizado e o motivo. A contenção segue o cenário fixo da demo em ambos os caminhos. A verificação do Noid consulta o conector simulado em um banco transitório. O Devin CLI faz a edição ao vivo em uma cópia temporária da configuração.

No checkout, com o Devin CLI autenticado e disponível no PATH, rode:

```sh
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'
NOID_POST_INCIDENT_DEMO=1 \
NOID_DEMO_REHEARSAL=fixtures/gateway-defaults/rehearsal.json \
NOID_DATABASE_URL=sqlite:////tmp/noid-post-incident-panel.sqlite3 \
.venv/bin/noid serve --port 8078
```

Abra <http://127.0.0.1:8078/demo/post-incident>. A demo usa o servidor local do Noid e uma execução do Devin por vez.

1. Clique em **Reproduzir incidente**. Mostre a categoria e o escore do Simple Jev, ou o replay identificado em caso de falha, e a consulta do filtro simulado para os gateways 17 e 18.
2. Expanda **Ver contexto enviado ao Devin** e clique em **Preparar correção com Devin**. O painel mostra a execução ao vivo sem esperar a resposta na requisição.
3. Abra o **PR de correção no GitHub** e os resultados do ensaio anterior enquanto o Devin trabalha. O PR é um rascunho com um commit para reproduzir a falha e outro para corrigi-la.
4. Quando a execução terminar, compare os resultados desta execução com os do ensaio. O painel mostra o diff e a saída real do mesmo teste antes e depois da mudança.

Use **Reiniciar demo** para ensaiar novamente. Cada acionamento usa uma cópia nova do perfil de fábrica original. O PR arquivado representa o ensaio anterior. As execuções seguintes produzem evidência local para revisão.

Para ensaiar sem depender do classificador, inicie o servidor com `NOID_JEV_REPLAY=1`. O endpoint público funciona sem chave e aceita as opções `SIMPLE_JEV_URL` e `SIMPLE_JEV_MODEL` da integração existente. Quando configurada, `FEATHERLESS_API_KEY` fica no servidor e seleciona o endpoint de produção por padrão.
