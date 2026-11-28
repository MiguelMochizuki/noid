"""Dataset NetFlow do laboratório: inventário dos dispositivos e replay ao vivo."""

from __future__ import annotations

import csv
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from sqlalchemy import select
from sqlalchemy.engine import Connection

from .db import assets, audit
from .flowio import _parse_ts
from .ingest import _insert_binding

# Equipamentos que o agente nunca contém sozinho (clínicos e núcleo bancário).
PROTECTED_TYPES = {
    "Bomba de infusao", "Monitor sinais vitais", "Tomografo", "Servidor PACS",
    "Servidor Prontuario (PEP)", "Sensor temperatura (vacinas)", "HSM",
    "Servidor Core Banking",
}
VALID_FROM = datetime(2026, 1, 1)
# Colunas que um sensor não observa (gabarito do gerador e dicas como "Stratum mining").
ANSWER_COLUMNS = {"label", "classe", "anomaly_type", "severity", "risk_score", "mitre_attack",
                  "evidencia", "app_guess"}


def seed_devices(conn: Connection, path: Path) -> int:
    """Cadastra os dispositivos do dataset como ativos com IP fixo.

    Cada dispositivo vira um ativo (nome = `device_id`) e um vínculo IP→ativo
    no segmento `vlan-N`. Tipos clínicos e do núcleo bancário entram como
    protegidos. Rodar de novo não duplica nada.

    Args:
        conn: Conexão dentro de uma transação.
        path: Caminho do `devices.csv`.

    Returns:
        Quantos ativos foram criados nesta chamada.
    """
    created = 0
    for dev in csv.DictReader(Path(path).open(encoding="utf-8")):
        asset_id = conn.scalar(select(assets.c.id).where(assets.c.name == dev["device_id"]))
        if asset_id is None:
            protected = dev["device_type"] in PROTECTED_TYPES
            asset_id = conn.execute(assets.insert().values(
                name=dev["device_id"], asset_type=dev["device_type"],
                criticality="high" if protected else "medium", protected=protected,
                mac=dev["mac"], hostname=dev["device_name"],
                notes=dev["sector"])).inserted_primary_key[0]
            created += 1
        _insert_binding(conn, asset_id, f"vlan-{dev['vlan']}", dev["ip"],
                        VALID_FROM, None, "inventory", 90)
    audit(conn, "replay", "inventory_loaded", "inventory", str(path), f"{created} ativos")
    return created


def replay_flows(path: Path, post: Callable[[list[dict]], None], *, speed: float = 720,
                 batch: int = 500, sleep: Callable[[float], None] = time.sleep) -> int:
    """Envia os fluxos do dataset em ordem de horário, com o relógio acelerado.

    As colunas do gabarito (`ANSWER_COLUMNS`) são removidas antes do envio.

    Args:
        path: CSV de fluxos (`data/netflow_flows.csv`).
        post: Recebe cada lote; na CLI, faz `POST /api/flows`.
        speed: Aceleração do relógio (720 = 24h em 2 min); 0 envia sem esperar.
        batch: Fluxos por lote.
        sleep: Função de espera, trocável nos testes.

    Returns:
        Quantos fluxos foram enviados.
    """
    rows = sorted(({k: v for k, v in r.items() if k not in ANSWER_COLUMNS}
                   for r in csv.DictReader(Path(path).open(encoding="utf-8"))),
                  key=lambda r: _parse_ts(r["ts_start"]))
    sent, previous = 0, None
    for start in range(0, len(rows), batch):
        chunk = rows[start:start + batch]
        first = _parse_ts(chunk[0]["ts_start"])
        if previous is not None and speed > 0:
            sleep(max(0.0, (first - previous).total_seconds() / speed))
        post(chunk)
        previous = first
        sent += len(chunk)
    return sent
