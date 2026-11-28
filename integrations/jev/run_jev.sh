#!/usr/bin/env bash
# Classifica os fluxos do Noid com o Jev (TypeSafe) e junta o resultado ao dataset.
# Requer: uv, Python 3.13 e TYPESAFE_API_KEY no ambiente (ou no .env do jev-ids).
# Uso: JEV_ROOT=../jev-ids bash integrations/jev/run_jev.sh
set -euo pipefail

NOID_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
JEV_ROOT="${JEV_ROOT:-$NOID_ROOT/../jev-ids}"
SPLIT="${SPLIT:-paper}"
TEST_SIZE="${TEST_SIZE:-2000}"
THRESHOLD="${THRESHOLD:-0.5}"
RESULTS="$JEV_ROOT/results/noid"

if [ ! -d "$JEV_ROOT" ]; then
  git clone https://github.com/jev-ids/jev-ids.git "$JEV_ROOT"
fi
if [ -z "${TYPESAFE_API_KEY:-}" ] && ! grep -q TYPESAFE_API_KEY "$JEV_ROOT/.env" 2>/dev/null; then
  echo "Defina TYPESAFE_API_KEY (chave da TypeSafe) antes de rodar." >&2
  exit 1
fi

cd "$NOID_ROOT"
python3 integrations/jev/prepare_noid.py --flows data/netflow_flows.csv \
  --jev-root "$JEV_ROOT" --split "$SPLIT" --test-size "$TEST_SIZE"

cd "$JEV_ROOT"
uv sync -q
# Configuração recomendada pelo próprio Jev-IDS: rótulos voltam 200 fluxos depois,
# k começa em 1 por categoria e o Selector escolhe exemplos próximos.
uv run jev-ids run --dataset data/noid/dataset.json --detector jev --split "$SPLIT" \
  --delay 200 --k 1 --control aimd --selection score+nearest --seeds 0 \
  --results-dir "$RESULTS"
# Linha de base gratuita, para comparar no pitch.
uv run jev-ids run --dataset data/noid/dataset.json --detector knn --neighbours 4 --k all \
  --split "$SPLIT" --delay 200 --seeds 0 --results-dir "$RESULTS/baseline"

RUN_DIR="$(ls -td "$RESULTS"/*-noid-jev-* | head -1)"
KNN_DIR="$(ls -td "$RESULTS"/baseline/*-noid-knn-* | head -1)"
uv run jev-ids redo-errors "$RUN_DIR" || true  # refaz chamadas que falharam

cd "$NOID_ROOT"
python3 integrations/jev/merge_predictions.py --predictions "$RUN_DIR/predictions.jsonl" \
  --threshold "$THRESHOLD" --out data/netflow_flows_jev.csv --report data/jev_report.json
python3 integrations/jev/merge_predictions.py --predictions "$KNN_DIR/predictions.jsonl" \
  --out data/netflow_flows_knn.csv --report data/knn_report.json
echo "Pronto: data/netflow_flows_jev.csv e data/jev_report.json"
