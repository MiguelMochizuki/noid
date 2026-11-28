# Repasse da UI do Noid

## Abrir a demo

Na raiz do repositório, com Python 3.12 ou superior e o CLI sqlite3:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
demo_dir=$(mktemp -d)
sqlite3 "$demo_dir/demo-ui.db" < fixtures/ui-operacional.sql
export NOID_DATABASE_URL="sqlite:///$demo_dir/demo-ui.db"
export NOID_AUTO_REMEDIATE=1
export NOID_AUTO_REMEDIATE_DEVICE=cam-01
export NOID_AUTO_REMEDIATE_SIGNATURE='Noid lab: destino sinalizado'
noid serve --port 8766
```

Abra http://127.0.0.1:8766/operacao. A fixture contém quatro tickets sintéticos. O servidor escuta na interface local e usa o conector simulado. Para testar alterações, rode `python -m pytest -q`.

## Onde trabalhar

- src/noid/operations.html reúne navegação, estilos, quadro/lista e a função detail que exibe o ticket.
- src/noid/operations.py fornece a fila com tipo, responsável e revisão da última ação. src/noid/problem_types.py contém o catálogo dos 22 tipos.
- GET /api/operations e GET /api/devices alimentam o painel. GET /api/incidents/{id} retorna incident, asset, evidence, actions, action_events e reviews.
- POST /api/incidents/{id}/review recebe action_id. A revisão fica vinculada à ação verificada ou revertida, com operador e horário. A fila consulta a API a cada dois segundos.
- Comportamento acordado: sidebar sempre compacta, filtros imediatos e cartões agrupados pelo estado da API. O operador acompanha a atribuição pelo agente e registra a revisão do resultado.

## Próxima entrega: detalhe do ticket

Ao clicar no cartão, o operador precisa ver na primeira dobra qual máquina apresentou o problema, por que o agente agiu ou interrompeu a ação, o que foi executado e o que cabe revisar. Hoje o detalhe mostra a máquina, o registro e o resultado, mas ainda exige leitura da cronologia para juntar essas respostas. O redesenho está em aberto.

Use os quatro casos do banco para revisar a proposta:

| Ticket | O que a interface precisa explicar |
|---|---|
| #1 | cam-01. A contenção foi verificada no simulador e operador-demo já revisou a ação. Mostrar autoria e horário. |
| #2 | cam-01. O Noid tentou conter a máquina e encontrou outra ação ativa para o mesmo IP e segmento. Mostrar o conflito e a ação anterior que precisa ser conferida. |
| #3 | cam-02. O sensor registrou uma conexão fora do horário. A auditoria informa que o alerta ficou fora da política automática. |
| #4 | Origem sem máquina identificada. Mostrar IP e segmento e pedir conferência da identidade. |

A trilha de decisões de política aparece em GET /api/audit, que limita a resposta aos últimos 200 registros globais. Para exibir esse motivo de forma durável, a próxima implementação pode buscar registros por incidente no backend e incluí-los no detalhe. Distinguir uma tentativa bloqueada de uma regra verificada e da medição efetiva de tráfego.

![Fila operacional do Noid](painel.png)
