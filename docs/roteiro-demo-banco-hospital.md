# Noid · Roteiro para os jurados

**Duração sugerida: até 60 segundos, com os cliques.**

O ensaio completo levou **54,4 segundos**, da abertura ao fim da fala final. A tomada usou narração sintetizada e incluiu os cliques no painel, o download e a abertura dos dois PDFs no Preview.

### Preparação

Na raiz do repositório, com o ambiente local ativo, suba o simulador:

```sh
NOID_CONNECTOR=sim noid serve --port 8773
```

Abra o [painel da demo](http://127.0.0.1:8773/) na seção **Cenários da demo**. Deixe a lista de downloads do navegador à mão.

### Abertura · 5 s

“Rodamos dois cenários fictícios no Noid.”

### Banco · 23 s

Abra o dossiê e mostre os alertas vinculados. Volte ao painel, clique em **Baixar ficha em PDF** e abra o arquivo baixado para mostrar as lacunas.

“O Noid agrupou três alertas e descartou uma duplicata. Contas e valores são fictícios. A apuração financeira ficou em aberto.”

### Hospital · 24 s

Abra o dossiê e mostre **Resultados do replay e limites do cenário**. Volte ao painel, clique em **Baixar ficha em PDF** e abra o arquivo baixado para mostrar as lacunas.

“O Noid recusou a aprovação de contenção do ativo protegido e encaminhou a identidade ambígua para revisão. A disponibilidade é fictícia. O impacto clínico ficou sem medição.”

### Fechamento · 8 s

“Os dossiês ligam registros a controles da ISO 27001. As fichas mostram o que falta validar.”
