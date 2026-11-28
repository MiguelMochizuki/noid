#!/usr/bin/env python3
"""Classifica os fluxos do Noid com o Simple Jev (Featherless), sem SDK.

O Simple Jev é a implementação aberta do Jev hospedada pela Featherless
(https://featherless.ai/simple-jev/). A API é compatível com a do Jev:
POST /v1/classifier com `state` e `questions` (noul + choice) e resposta em
`answers`. Este script lê o pool e o split gerados por prepare_noid.py e
grava predictions.jsonl no mesmo formato do jev-ids, para que
merge_predictions.py funcione igual.

Por fluxo, o Simple Jev recebe as colunas, a descrição das categorias,
1 exemplo rotulado por categoria (o mais parecido no pool) e o fluxo em teste.

Uso (demo pública, sem chave, 2 req/s e 2k tokens de contexto):
  python integrations/jev/simple_jev_classify.py --data ../jev-ids/data/noid --limit 300
Com plano pago da Featherless:
  SIMPLE_JEV_URL=<endpoint do plano> FEATHERLESS_API_KEY=... python ... --rps 10
"""
import argparse
import csv
import json
import math
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

DEMO_URL = "https://simple-jev-demo-api.featherless.ai/v1/classifier"
DEMO_MODEL = "featherless-ai/gemma-4-26B-A4B-classifier"
NUMERIC = ["Dst Port", "Flow Duration (s)", "Packets", "Bytes", "Bytes/Packet", "Packets/s", "Hour of Day"]


def load(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def vec(row, symbolic):
    v = [math.log1p(max(0.0, float(row[c]))) for c in NUMERIC]
    return v, tuple(row[c] for c in symbolic)


def distance(a, b):
    (na, sa), (nb, sb) = a, b
    return sum((x - y) ** 2 for x, y in zip(na, nb)) + 2.0 * sum(x != y for x, y in zip(sa, sb))


def record(row, features):
    return ",".join(row[f] for f in features)


def build_request(model, card, categories, flow, examples):
    features = card["features"]
    state = {
        "instructions": (
            "You are given one record of a network flow from a device in a bank, a hospital or a school, "
            "described by `columns`. Decide whether `flows.under_test` is an attack or anomaly rather than normal "
            "traffic, and which category it belongs to. The labeled `examples` are references; judge the record "
            "by its own values and do not assume a category only because it appears among the examples."
        ),
        "columns": ",".join(features),
        "examples": [{"record": record(e, features), "category": e["category"]} for e in examples],
        "flows": {"under_test": record(flow, features)},
    }
    return {
        "model": model,
        "state": state,
        "questions": {
            "is_attack": {
                "type": "noul",
                "instructions": "Is the flow `flows.under_test` an attack or anomaly rather than normal traffic?",
            },
            "category": {
                "type": "choice",
                "instructions": "Which category does the flow `flows.under_test` belong to?",
                "criteria": categories,
            },
        },
    }


def post(url, body, key, retries=5):
    data = json.dumps(body).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "noid-jev/0.1"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read()), attempt
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            return {"error": f"HTTP {e.code}: {e.read()[:300].decode(errors='replace')}"}, attempt
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            return {"error": str(e)}, attempt
    return {"error": "sem resposta"}, retries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True, help="pasta com dataset.json, pool.csv e splits/ (prepare_noid.py)")
    ap.add_argument("--split", default="paper")
    ap.add_argument("--url", default=os.environ.get("SIMPLE_JEV_URL", DEMO_URL))
    ap.add_argument("--model", default=os.environ.get("SIMPLE_JEV_MODEL", DEMO_MODEL))
    ap.add_argument("--rps", type=float, default=1.8, help="requisições por segundo (demo: máx. 2)")
    ap.add_argument("--limit", type=int, default=0, help="julgar só os N primeiros fluxos (0 = todos)")
    ap.add_argument("--out", type=Path, default=Path("results/simple_jev/predictions.jsonl"))
    a = ap.parse_args()
    key = os.environ.get("FEATHERLESS_API_KEY")

    card = json.loads((a.data / "dataset.json").read_text(encoding="utf-8"))
    prompt = json.loads((a.data.parent.parent / "prompts" / card["name"] / "jev.json").read_text(encoding="utf-8")) \
        if (a.data.parent.parent / "prompts" / card["name"] / "jev.json").exists() else None
    categories = prompt["state"]["categories"] if prompt else {c: None for c in card["categories"]}
    symbolic = [s for s in card["symbolic"]]

    pool = load(a.data / "pool.csv")
    test = load(a.data / "splits" / f"{a.split}.csv")
    if a.limit:
        test = test[: a.limit]
    pool_vec = [(r, vec(r, symbolic)) for r in pool]
    by_cat = {}
    for r, v in pool_vec:
        by_cat.setdefault(r["category"], []).append((r, v))

    a.out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if a.out.exists():  # retoma um run interrompido
        for line in a.out.open(encoding="utf-8"):
            p = json.loads(line)
            if not p.get("error"):
                done.add(p["row_id"])

    interval = 1.0 / a.rps
    n_ok = n_err = 0
    with a.out.open("a", encoding="utf-8") as fh:
        for i, flow in enumerate(test, 1):
            rid = int(flow["row_id"])
            if rid in done:
                continue
            fv = vec(flow, symbolic)
            # 1 exemplo por categoria do pool: o mais parecido com o fluxo em teste.
            examples = [min(items, key=lambda t: distance(fv, t[1]))[0] for items in by_cat.values()]
            body = build_request(a.model, card, categories, flow, examples)
            t0 = time.time()
            resp, retries = post(a.url, body, key)
            latency = (time.time() - t0) * 1000
            row = {"detector": "simple-jev", "row_id": rid, "category_true": flow["category"],
                   "is_attack": int(flow["category"] != card["benign"]),
                   "novel_attack": flow["novel_attack"] == "1", "latency_ms": round(latency, 1),
                   "retries": retries, "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            if "error" in resp:
                row["error"] = resp["error"]
                n_err += 1
            else:
                ans = resp.get("answers", {})
                row.update(model=resp.get("model", a.model),
                           p_attack=ans.get("is_attack", {}).get("noul"),
                           category_pred=ans.get("category", {}).get("choice"),
                           confidence=ans.get("category", {}).get("confidence"),
                           usage=resp.get("usage"))
                n_ok += 1
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            if i % 50 == 0:
                print(f"{i}/{len(test)} ok={n_ok} erros={n_err}", flush=True)
            time.sleep(max(0.0, interval - (time.time() - t0)))
    print(f"fim: ok={n_ok} erros={n_err} -> {a.out}")


if __name__ == "__main__":
    main()
