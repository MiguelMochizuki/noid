#!/usr/bin/env python3
"""Converte data/netflow_flows.csv para o formato de dataset do Jev-IDS.

Escreve dentro do clone do jev-ids (github.com/jev-ids/jev-ids):
  data/noid/dataset.json     card do dataset (features, categorias, benigna)
  data/noid/pool.csv         fluxos que o Jev pode ver como exemplos rotulados
  data/noid/splits/<split>.csv  fluxos que o Jev vai classificar
  prompts/noid/jev.json      template da requisição ao Jev
e, ao lado do CSV de origem, data/jev_rowmap.csv (row_id -> flow_id).

O Jev só recebe atributos de rede observáveis por um sensor. Ficam fora
tudo o que entrega a resposta: rótulo, severidade, evidência, app_guess,
dst_asn_org (nomes como "AS-MINING-POOL"), IPs e device_id.

Uso:
  python integrations/jev/prepare_noid.py --flows data/netflow_flows.csv \
      --jev-root ../jev-ids --test-size 2000 --seed 7
"""
import argparse
import csv
import json
import random
from collections import defaultdict
from datetime import datetime
from pathlib import Path

NAME = "noid"
BENIGN = "BENIGN"

# Coluna do CSV do Noid -> nome da feature no card do Jev, na ordem do card.
FEATURES = [
    ("dst_port", "Dst Port"),
    ("protocol", "Protocol"),
    ("duration_s", "Flow Duration (s)"),
    ("packets", "Packets"),
    ("bytes", "Bytes"),
    ("bytes_per_pkt", "Bytes/Packet"),
    ("pkts_per_s", "Packets/s"),
    ("tcp_flags", "TCP Flags"),
    ("direction", "Direction"),
    ("dst_scope", "Remote Scope"),
    ("dst_country", "Remote Country"),
    ("hour", "Hour of Day"),
    ("is_iot", "IoT Device"),
    ("device_type", "Device Type"),
]
SYMBOLIC = ["Protocol", "TCP Flags", "Direction", "Remote Scope", "Remote Country", "IoT Device", "Device Type"]

# Categorias: a benigna e os 11 tipos de anomalia do gerador.
CATEGORIES = {
    BENIGN: "normal traffic of bank, hospital and school devices: transactions, telemetry, HL7/DICOM, video, office and web use.",
    "botnet_c2_mirai": "an IoT device enrolled in a Mirai-like botnet, talking Telnet to its controller and scanning the internet on port 23.",
    "ddos_participacao": "a device taking part in a denial-of-service flood, sending high-rate SYN packets to one external target.",
    "exfiltracao_dados": "large uploads of internal data to an external host never seen before, often outside business hours.",
    "movimento_lateral_smb": "a host reaching many internal hosts over SMB, RPC or WinRM in a short time, moving laterally.",
    "dns_tunneling": "data hidden in many long DNS queries to a resolver outside the organisation.",
    "port_scan_interno": "a device probing many ports of internal hosts with SYN packets and no reply.",
    "ransomware_smb": "massive SMB writes to the shares of many internal hosts, as ransomware encrypting files.",
    "comunicacao_pais_incomum": "a device that usually talks only to known services contacting a host in an unusual country.",
    "cryptomining": "a persistent connection to a cryptocurrency mining pool over the Stratum protocol.",
    "brute_force_ssh": "repeated short SSH sessions from an external host, guessing credentials.",
    "beaconing_c2": "small HTTPS connections at regular intervals to a command-and-control server.",
}
# Tipos ausentes do pool: o Jev os vê pela primeira vez no teste (zero-day).
NOVEL = {"ransomware_smb", "dns_tunneling", "beaconing_c2"}


def category_of(row):
    return row["anomaly_type"] if row["label"] == "1" else BENIGN


def to_record(row, row_id):
    out = {"row_id": row_id}
    for col, feat in FEATURES:
        if col == "hour":
            v = str(datetime.fromisoformat(row["ts_start"]).hour)
        else:
            v = row[col]
        # O Jev-IDS junta as features com vírgula, então nenhum valor pode ter vírgula.
        v = v.replace(",", "|") if v else "none"
        out[feat] = v
    cat = category_of(row)
    out["category"] = cat
    out["novel_attack"] = "1" if cat in NOVEL else "0"
    out["end"] = row["ts_end"]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", type=Path, default=Path("data/netflow_flows.csv"))
    ap.add_argument("--jev-root", type=Path, required=True, help="clone do jev-ids")
    ap.add_argument("--split", default="paper")
    ap.add_argument("--test-size", type=int, default=2000, help="fluxos enviados ao Jev (custo ~US$0,25-1,30 por 2.000)")
    ap.add_argument("--attack-share", type=float, default=0.5, help="fração de ataques no teste")
    ap.add_argument("--pool-benign", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rng = random.Random(a.seed)

    with a.flows.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    by_cat = defaultdict(list)
    for i, r in enumerate(rows):
        by_cat[category_of(r)].append((i, r))

    pool, test = [], []
    attack_cats = [c for c in CATEGORIES if c != BENIGN]
    per_attack = int(a.test_size * a.attack_share) // len(attack_cats)
    n_benign_test = a.test_size - per_attack * len(attack_cats)

    for cat, items in by_cat.items():
        items.sort(key=lambda t: t[1]["ts_start"])
        half = len(items) // 2
        early, late = items[:half], items[half:]
        # Teste sempre da metade posterior no tempo, para o pool nunca "ver o futuro".
        n_test = n_benign_test if cat == BENIGN else per_attack
        test += rng.sample(late, min(n_test, len(late)))
        if cat in NOVEL:
            continue  # zero-day: nenhum exemplo no pool
        if cat == BENIGN:
            early = rng.sample(early, min(a.pool_benign, len(early)))
        pool += early

    header = ["row_id"] + [f for _, f in FEATURES] + ["category", "novel_attack", "end"]
    ddir = a.jev_root / "data" / NAME
    (ddir / "splits").mkdir(parents=True, exist_ok=True)
    for path, items in ((ddir / "pool.csv", pool), (ddir / "splits" / f"{a.split}.csv", test)):
        items.sort(key=lambda t: t[1]["ts_end"])
        with path.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=header)
            w.writeheader()
            w.writerows(to_record(r, i) for i, r in items)

    card = {
        "name": NAME,
        "source": "Noid synthetic NetFlow, 55 devices, bank/health/education, generated by data_generator/generate_netflow.py",
        "features": [f for _, f in FEATURES],
        "symbolic": SYMBOLIC,
        "categories": list(CATEGORIES),
        "benign": BENIGN,
        "attack_names": {c: [c] for c in CATEGORIES if c != BENIGN},
    }
    (ddir / "dataset.json").write_text(json.dumps(card, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    prompt = {
        "model": "jev-1.13.0",
        "state": {
            "instructions": (
                "You are given one record of a network flow from a device in a bank, a hospital or a school, "
                "described by the columns listed below. Decide whether the flow is an attack or anomaly rather "
                "than normal traffic, and which category it belongs to. Labeled example records may be provided; "
                "use them as reference. Judge the record by its own values: do not assume a category is present "
                "only because it appears among the examples."
            ),
            "columns": ",".join(f for _, f in FEATURES),
            "categories": CATEGORIES,
        },
        "questions": {
            "is_attack": {
                "type": "noul",
                "instructions": "Is the flow `flows.under_test` an attack or anomaly rather than normal traffic? "
                                "Judge it by `instructions` and `columns`, and by the labeled `examples` when they are present.",
            },
            "category": {
                "type": "choice",
                "instructions": "Which category in `categories` does the flow `flows.under_test` belong to?",
            },
        },
    }
    pdir = a.jev_root / "prompts" / NAME
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "jev.json").write_text(json.dumps(prompt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    rowmap = a.flows.parent / "jev_rowmap.csv"
    with rowmap.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["row_id", "flow_id", "in"])
        w.writerows([i, r["flow_id"], "pool"] for i, r in pool)
        w.writerows([i, r["flow_id"], a.split] for i, r in test)

    n_att = sum(1 for _, r in test if r["label"] == "1")
    print(f"pool={len(pool)} teste={len(test)} (ataques={n_att}, zero-day={sorted(NOVEL)})")
    print(f"card: {ddir/'dataset.json'}\nprompt: {pdir/'jev.json'}")


if __name__ == "__main__":
    main()
