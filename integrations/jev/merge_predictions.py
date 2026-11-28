#!/usr/bin/env python3
"""Junta as previsões do Jev ao dataset do Noid e mede o acerto contra o gabarito.

Entrada: data/netflow_flows.csv, data/jev_rowmap.csv e o predictions.jsonl de um run do jev-ids.
Saída:
  data/netflow_flows_jev.csv  só os fluxos julgados, com jev_p_attack, jev_verdict, jev_category,
                              jev_confidence, jev_acerto_binario, jev_acerto_categoria
  data/jev_report.json        métricas (geral, por categoria, por setor, zero-day, por incidente)

Uso:
  python integrations/jev/merge_predictions.py \
      --predictions ../jev-ids/results/<run>/predictions.jsonl --threshold 0.5
"""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


def f1(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return round(p, 4), round(r, 4), round(2 * p * r / (p + r), 4) if p + r else 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", type=Path, default=Path("data/netflow_flows.csv"))
    ap.add_argument("--rowmap", type=Path, default=Path("data/jev_rowmap.csv"))
    ap.add_argument("--predictions", type=Path, required=True)
    ap.add_argument("--threshold", type=float, default=0.5, help="corte em p_attack para ANOMALIA")
    ap.add_argument("--out", type=Path, default=Path("data/netflow_flows_jev.csv"))
    ap.add_argument("--report", type=Path, default=Path("data/jev_report.json"))
    a = ap.parse_args()

    rowmap = {}
    with a.rowmap.open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            rowmap[int(r["row_id"])] = r["flow_id"]

    preds, errors = {}, 0
    with a.predictions.open(encoding="utf-8") as fh:
        for line in fh:
            p = json.loads(line)
            if p.get("error") or p.get("p_attack") is None:
                errors += 1
                continue
            preds[rowmap[p["row_id"]]] = p

    with a.flows.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        cols = reader.fieldnames + ["jev_p_attack", "jev_verdict", "jev_category", "jev_confidence",
                                    "jev_acerto_binario", "jev_acerto_categoria", "jev_novel", "jev_model"]
        judged = []
        for r in reader:
            p = preds.get(r["flow_id"])
            if not p:
                continue
            verdict = int(p["p_attack"] >= a.threshold)
            true_cat = r["anomaly_type"] if r["label"] == "1" else "BENIGN"
            r.update(jev_p_attack=p["p_attack"], jev_verdict="ANOMALIA" if verdict else "NORMAL",
                     jev_category=p.get("category_pred", ""), jev_confidence=p.get("confidence", ""),
                     jev_acerto_binario=int(verdict == int(r["label"])),
                     jev_acerto_categoria=int(p.get("category_pred") == true_cat),
                     jev_novel=int(bool(p.get("novel_attack"))), jev_model=p.get("model", ""))
            judged.append(r)

    with a.out.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(judged)

    def binary(subset):
        tp = sum(1 for r in subset if r["label"] == "1" and r["jev_verdict"] == "ANOMALIA")
        fp = sum(1 for r in subset if r["label"] == "0" and r["jev_verdict"] == "ANOMALIA")
        fn = sum(1 for r in subset if r["label"] == "1" and r["jev_verdict"] == "NORMAL")
        tn = len(subset) - tp - fp - fn
        prec, rec, f = f1(tp, fp, fn)
        return {"n": len(subset), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precisao": prec, "recall": rec, "f1": f}

    by_cat = defaultdict(list)
    by_sector = defaultdict(list)
    by_device = defaultdict(list)
    for r in judged:
        by_cat[r["anomaly_type"] or "BENIGN"].append(r)
        by_sector[r["sector"]].append(r)
        if r["label"] == "1":
            by_device[(r["device_id"], r["anomaly_type"])].append(r)

    report = {
        "threshold": a.threshold,
        "julgados": len(judged),
        "chamadas_com_erro": errors,
        "geral": binary(judged),
        "acerto_categoria": round(sum(r["jev_acerto_categoria"] for r in judged) / max(1, len(judged)), 4),
        "zero_day": binary([r for r in judged if r["jev_novel"] or r["label"] == "0"]),
        "por_setor": {s: binary(v) for s, v in by_sector.items()},
        "por_categoria": {
            c: {"n": len(v),
                "detectados_como_anomalia": sum(1 for r in v if r["jev_verdict"] == "ANOMALIA"),
                "categoria_correta": sum(r["jev_acerto_categoria"] for r in v),
                "categoria_mais_prevista": Counter(r["jev_category"] for r in v).most_common(1)[0][0]}
            for c, v in sorted(by_cat.items())
        },
        # Incidente detectado = pelo menos um fluxo dele marcado como anomalia.
        "por_incidente": [
            {"device_id": d, "anomaly_type": t, "fluxos_julgados": len(v),
             "fluxos_detectados": sum(1 for r in v if r["jev_verdict"] == "ANOMALIA"),
             "detectado": any(r["jev_verdict"] == "ANOMALIA" for r in v)}
            for (d, t), v in sorted(by_device.items())
        ],
    }
    inc = report["por_incidente"]
    report["incidentes_detectados"] = f"{sum(i['detectado'] for i in inc)}/{len(inc)}"
    a.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    g = report["geral"]
    print(f"julgados={len(judged)} erros={errors} F1={g['f1']} precisao={g['precisao']} recall={g['recall']} "
          f"categoria={report['acerto_categoria']} incidentes={report['incidentes_detectados']}")


if __name__ == "__main__":
    main()
