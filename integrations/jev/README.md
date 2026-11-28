# Integração com o JEV (Jev-IDS)

O [Jev-IDS](https://github.com/jev-ids/jev-ids) classifica cada fluxo com o Jev, o System One Model da TypeSafe. Para cada fluxo ele devolve `p_attack` (probabilidade de ataque) e uma categoria. Aqui o Jev faz a classificação dos fluxos do Noid. O rótulo injetado pelo gerador (`label`, `anomaly_type`) serve de gabarito para medir o acerto.

```
data/netflow_flows.csv ──prepare_noid.py──▶ jev-ids/data/noid/{dataset.json,pool.csv,splits/paper.csv}
                                            jev-ids/prompts/noid/jev.json
                       jev-ids run (Jev) ──▶ results/.../predictions.jsonl
                  merge_predictions.py ──▶ data/netflow_flows_jev.csv + data/jev_report.json
```

## Como rodar

### Opção 1: Simple Jev (Featherless), sem chave

O [Simple Jev](https://featherless.ai/simple-jev/) é a implementação aberta do Jev hospedada pela Featherless. A demo pública não pede chave, mas tem limite de 2 requisições/s e 2 mil tokens de contexto. Cada fluxo nosso ocupa cerca de 900 tokens.

```bash
bash integrations/jev/run_simple_jev.sh            # todos os ~1.850 fluxos, cerca de 17 min
LIMIT=300 bash integrations/jev/run_simple_jev.sh  # amostra rápida, cerca de 3 min
```

O script retoma de onde parou se for interrompido. Por fluxo, envia 1 exemplo rotulado por categoria (o mais parecido no pool) e duas perguntas: `is_attack` (noul) e `category` (choice).

Com plano pago, defina `SIMPLE_JEV_URL` (o endpoint do plano), `FEATHERLESS_API_KEY` e `RPS`. O modelo padrão é `featherless-ai/gemma-4-26B-A4B-classifier`; para trocar, use `SIMPLE_JEV_MODEL`.

### Opção 2: Jev da TypeSafe (Jev-IDS)

```bash
export TYPESAFE_API_KEY=...        # chave da TypeSafe
JEV_ROOT=../jev-ids bash integrations/jev/run_jev.sh
```

O script clona o jev-ids se ele não existir, prepara o dataset, roda o Jev e uma linha de base kNN gratuita, e junta os resultados. Para 2.000 fluxos, o README do Jev-IDS reporta custo entre US$ 0,25 e 1,30 e cerca de 0,3 s por chamada. Rodando uma chamada por vez, são cerca de 10 minutos.

## O que o Jev vê e o que não vê

O Jev recebe só o que um sensor de rede observaria: porta, protocolo, duração, pacotes, bytes, bytes/pacote, pacotes/s, flags TCP, direção, escopo, país remoto, hora, se é IoT e o tipo do dispositivo.

Ficam de fora os campos que entregariam a resposta: `label`, `classe`, `severity`, `evidencia`, `app_guess` (por exemplo "Stratum mining"), `dst_asn_org` (por exemplo "AS-MINING-POOL"), IPs e `device_id`.

Desenho do teste:
- **Separação no tempo.** De cada categoria, a metade mais antiga dos fluxos vai para o pool de exemplos e a mais recente para o teste.
- **Zero-day.** `ransomware_smb`, `dns_tunneling` e `beaconing_c2` ficam fora do pool. O Jev só vê esses tipos no teste.
- **Rótulos atrasados.** Como no artigo do Jev-IDS, cada rótulo só volta ao Jev 200 fluxos depois do julgamento (`--delay 200`).

## Saídas

- `data/netflow_flows_jev.csv` traz os fluxos julgados mais as colunas `jev_p_attack`, `jev_verdict`, `jev_category`, `jev_confidence`, `jev_acerto_binario` e `jev_acerto_categoria`. É o arquivo que o dashboard consome.
- `data/jev_report.json` traz precisão, recall e F1 (no geral, por setor e nos zero-day), o acerto por categoria e quantos incidentes tiveram pelo menos um fluxo detectado.

## Linha de base (kNN, sem custo, já rodada)

Com 1.852 fluxos de teste e seed 0, o kNN teve F1 de 0,88 (precisão 0,99, recall 0,80). Acertou a categoria em 89% dos fluxos e detectou 11 de 12 incidentes. Nos zero-day, porém, o recall cai para 0,33. É aí que o Jev precisa mostrar ganho.

## Limitações

- **Dataset sintético e fácil.** Os números medem o encaixe do Jev com o nosso gerador, não com tráfego real.
- **Corte fixo.** O padrão é `p_attack ≥ 0,5`. O Jev-IDS calibra o corte num fluxo de desenvolvimento separado; aqui isso não foi feito.
- **`Device Type` ajuda o modelo.** Um sensor real só tem essa informação com inventário, que a RFC do Noid já prevê.
