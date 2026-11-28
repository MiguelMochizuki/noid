"""Registros de fluxo: normalizacao, ingestao e dedup.

Aceita o formato do dataset NetFlow do laboratorio (CSV com colunas
sniffadas/features) e JSONL enxuto para o feed ao vivo. Cada registro
vira uma linha em `flows`; a dedup usa sha1 dos campos de identidade.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from .db import audit, flows, utcnow

FLOW_SOURCE = "noid-flow-feed"


@dataclass(frozen=True)
class FlowRecord:
    ts_start: datetime
    src_ip: str
    dst_ip: str
    segment: str = "unknown"
    src_port: int | None = None
    dst_port: int | None = None
    proto: str | None = None
    packets: int | None = None
    nbytes: int | None = None
    duration_s: float | None = None
    direction: str | None = None
    dst_scope: str | None = None
    dst_country: str | None = None
    dst_asn_org: str | None = None
    is_iot: bool | None = None
    device_id: str | None = None
    vlan: int | None = None
    flow_id: str | None = None
    raw: str = ""

    @property
    def ts_end(self) -> datetime | None:
        if self.duration_s is None:
            return None
        from datetime import timedelta
        return self.ts_start + timedelta(seconds=self.duration_s)


def _parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _to_int(value) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _to_float(value) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _norm_ip(value) -> str:
    return str(ip_address(str(value)))


def segment_for(record: FlowRecord, vlan_map: dict[int, str] | None = None,
                default: str = "unknown") -> str:
    """Segmento do fluxo: campo explicito > mapa de VLAN > default."""
    if record.segment and record.segment != "unknown":
        return record.segment
    if record.vlan is not None and vlan_map and record.vlan in vlan_map:
        return vlan_map[record.vlan]
    if record.vlan is not None:
        return f"vlan-{record.vlan}"
    return default


def flow_key(record: FlowRecord, segment: str) -> str:
    """Identidade estavel do fluxo para dedup entre reprocessamentos."""
    canon = "|".join(str(v) for v in (
        record.ts_start.isoformat(), segment, record.src_ip,
        record.src_port, record.dst_ip, record.dst_port, record.proto,
        record.packets, record.nbytes, record.flow_id))
    return hashlib.sha1(canon.encode()).hexdigest()


def parse_flow(row: dict) -> FlowRecord | None:
    """Normaliza um dict de fluxo (CSV do dataset ou JSONL do feed)."""
    ts = row.get("ts_start") or row.get("timestamp") or row.get("start")
    src = row.get("src_ip") or row.get("src")
    dst = row.get("dst_ip") or row.get("dst")
    if not ts or not src or not dst:
        return None
    try:
        return FlowRecord(
            ts_start=_parse_ts(ts),
            src_ip=_norm_ip(src),
            dst_ip=_norm_ip(dst),
            segment=str(row.get("segment") or "unknown"),
            src_port=_to_int(row.get("src_port")),
            dst_port=_to_int(row.get("dst_port") or row.get("dport")),
            proto=(row.get("proto") or row.get("protocol") or "").upper() or None,
            packets=_to_int(row.get("packets")),
            nbytes=_to_int(row.get("bytes") or row.get("nbytes")),
            duration_s=_to_float(row.get("duration_s") or row.get("duration")),
            direction=(row.get("direction") or "").lower() or None,
            dst_scope=(row.get("dst_scope") or "").lower() or None,
            dst_country=row.get("dst_country"),
            dst_asn_org=row.get("dst_asn_org"),
            is_iot=(None if row.get("is_iot") in (None, "")
                    else bool(_to_int(row.get("is_iot")))),
            device_id=row.get("device_id"),
            vlan=_to_int(row.get("vlan")),
            flow_id=(None if row.get("flow_id") in (None, "")
                     else str(row.get("flow_id"))),
            raw=json.dumps(row, sort_keys=True, default=str),
        )
    except (ValueError, TypeError):
        return None


def iter_flow_dicts(path: Path) -> Iterable[dict]:
    """Itera dicts de fluxo: CSV (cabecalho) ou JSONL."""
    path = Path(path)
    text = path.read_text()
    if path.suffix.lower() == ".csv" or text.lstrip().startswith(
            ("flow_id,", "ts_start,")):
        yield from csv.DictReader(text.splitlines())
    else:
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                yield json.loads(line)


def load_flows(conn: Connection, records: Iterable[FlowRecord], *,
               source: str = FLOW_SOURCE, site: str = "lab",
               vlan_map: dict[int, str] | None = None) -> dict:
    """Persiste fluxos normalizados; retorna contadores de ingestao."""
    result = {"received": 0, "ingested": 0, "deduplicated": 0,
              "skipped": 0}
    for rec in records:
        result["received"] += 1
        segment = segment_for(rec, vlan_map)
        try:
            with conn.begin_nested():
                conn.execute(flows.insert().values(
                    source=source,
                    flow_key=flow_key(rec, segment),
                    observed_at=rec.ts_start,
                    received_at=utcnow(),
                    site=site,
                    segment=segment,
                    src_ip=rec.src_ip,
                    src_port=rec.src_port,
                    dst_ip=rec.dst_ip,
                    dst_port=rec.dst_port,
                    proto=rec.proto,
                    packets=rec.packets,
                    bytes=rec.nbytes,
                    duration_s=rec.duration_s,
                    direction=rec.direction,
                    dst_scope=rec.dst_scope,
                    dst_country=rec.dst_country,
                    dst_asn_org=rec.dst_asn_org,
                    is_iot=rec.is_iot,
                    device_id=rec.device_id,
                    raw=rec.raw,
                ))
            result["ingested"] += 1
        except IntegrityError:
            result["deduplicated"] += 1
    audit(conn, "noid", "flows_loaded", "flows", source,
          f"{result['ingested']} novos, {result['deduplicated']} dup")
    return result


def load_flows_file(conn: Connection, path: Path, **kwargs) -> dict:
    records = (r for r in (parse_flow(d) for d in iter_flow_dicts(path))
               if r is not None)
    return load_flows(conn, records, **kwargs)
