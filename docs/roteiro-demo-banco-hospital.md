# Noid · Roteiro para os jurados

**Duração sugerida: até 60 segundos, com os cliques.**

No roteiro anterior, o ensaio completo levou **54,4 segundos**, da abertura ao fim da fala final. A tomada usou narração sintetizada e incluiu os cliques no painel, o download e a abertura dos dois PDFs no Preview.

Com os dois PDFs já abertos no Preview antes do início, o ensaio do roteiro atualizado levou **53,3 segundos**. A tomada incluiu a narração sintetizada, os cliques para abrir os dossiês e a troca para as fichas.

### Preparação

Na raiz do repositório, com o ambiente local ativo, suba o simulador:

```sh
NOID_CONNECTOR=sim noid serve --port 8773
```

Abra o [painel da demo](http://127.0.0.1:8773/) na seção **Cenários da demo**. Antes de iniciar o cronômetro, clique em **Baixar ficha em PDF** nos dois cartões. Abra cada arquivo baixado no Preview, navegue até **Evidências e lacunas** e deixe as duas fichas abertas. Volte ao painel.

### Abertura · 5 s

“Rodamos dois cenários fictícios no Noid.”

### Banco · 23 s

Abra o dossiê e mostre os alertas vinculados. Alterne para a ficha do banco já aberta e mostre as lacunas. Volte ao painel.

“O Noid agrupou três alertas e descartou uma duplicata. Contas e valores são fictícios. A apuração financeira ficou em aberto.”

### Hospital · 24 s

Abra o dossiê e mostre **Resultados do replay e limites do cenário**. Alterne para a ficha do hospital já aberta e mostre as lacunas. Volte ao painel.

“O Noid recusou a aprovação de contenção do ativo protegido e encaminhou a identidade ambígua para revisão. A disponibilidade é fictícia. O impacto clínico ficou sem medição.”

### Fechamento · 8 s

“Os dossiês ligam registros a controles da ISO 27001. As fichas mostram o que falta validar.”
