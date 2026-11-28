#!/usr/bin/env python3
"""Verifica a integridade da cadeia de hashes do netflow_flows.csv.

Uso: python verify_chain.py ../data/netflow_flows.csv
Sai com código 1 e aponta a primeira linha adulterada, se houver.
"""
import csv
import hashlib
import json
import sys

INT_COLS = {"is_iot", "vlan", "src_port", "dst_port", "packets", "bytes", "label", "risk_score"}
FLOAT_COLS = {"duration_s", "bytes_per_pkt", "pkts_per_s"}


def main(path):
    prev = "0" * 64
    with open(path, encoding="utf-8") as fh:
        for n, row in enumerate(csv.DictReader(fh), 1):
            if row["prev_hash"] != prev:
                print(f"QUEBRA na linha {n} ({row['flow_id']}): prev_hash não confere")
                sys.exit(1)
            data = {}
            for k, v in row.items():
                if k in ("prev_hash", "record_hash"):
                    continue
                data[k] = int(v) if k in INT_COLS else float(v) if k in FLOAT_COLS else v
            payload = json.dumps(data, sort_keys=True, ensure_ascii=False, default=str)
            h = hashlib.sha256((prev + payload).encode()).hexdigest()
            if h != row["record_hash"]:
                print(f"ADULTERAÇÃO na linha {n} ({row['flow_id']})")
                sys.exit(1)
            prev = h
    print(f"OK — {n} registros íntegros. Hash final: {prev}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "../data/netflow_flows.csv")
