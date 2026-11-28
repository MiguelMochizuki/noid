#!/usr/bin/env bash
# Classifica os fluxos do Noid com o Simple Jev (Featherless) e junta o resultado ao dataset.
# Sem chave, usa a demo pública (2 req/s, 2k tokens). Para plano pago:
#   SIMPLE_JEV_URL=<endpoint> FEATHERLESS_API_KEY=... RPS=10 bash integrations/jev/run_simple_jev.sh
set -euo pipefail
NOID_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${WORK:-$NOID_ROOT/.jev_work}"
LIMIT="${LIMIT:-0}"     # 0 = todos os fluxos de teste (~1.850, cerca de 17 min na demo)
RPS="${RPS:-1.8}"
cd "$NOID_ROOT"
python3 integrations/jev/prepare_noid.py --flows data/netflow_flows.csv --jev-root "$WORK"
python3 integrations/jev/simple_jev_classify.py --data "$WORK/data/noid" --rps "$RPS" --limit "$LIMIT" \
  --out "$WORK/results/simple_jev/predictions.jsonl"
python3 integrations/jev/merge_predictions.py --predictions "$WORK/results/simple_jev/predictions.jsonl" \
  --out data/netflow_flows_jev.csv --report data/jev_report.json
echo "Pronto: data/netflow_flows_jev.csv e data/jev_report.json"
