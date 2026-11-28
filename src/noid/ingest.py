"""Ingestao: replay de Suricata EVE JSON, observacoes DHCP e inventario."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from sqlalchemy import func, select
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from .db import assets, audit, bindings, observations, utcnow

EVE_SOURCE = "suricata-eve"
DHCP_SOURCE = "dhcp"
INVENTORY_SOURCE = "inventory"


def parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _insert_binding(conn: Connection, asset_id: int, segment: str, ip: str,
                    valid_from: datetime, valid_to: datetime | None,
                    source: str, confidence: int) -> bool:
    """Binding e idempotente por (ativo, ip, segmento, inicio de validade)."""
    exists = conn.execute(
        select(bindings.c.id).where(
            bindings.c.asset_id == asset_id,
            bindings.c.segment == segment,
            bindings.c.ip == ip,
            bindings.c.valid_from == valid_from)).first()
    if exists is not None:
        return False
    conn.execute(bindings.insert().values(
        asset_id=asset_id, segment=segment, ip=ip,
        valid_from=valid_from, valid_to=valid_to,
        source=source, confidence=confidence))
    return True


@dataclass
class IngestResult:
    received: int = 0
    ingested: int = 0
    deduplicated: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)


def load_inventory(conn: Connection, path: Path) -> int:
    """Cadastra ativos e bindings estaticos do inventario do laboratorio."""
    doc = json.loads(Path(path).read_text())
    count = 0
    for a in doc.get("assets", []):
        row = conn.execute(
            select(assets.c.id).where(assets.c.name == a["name"])
        ).first()
        if row is None:
            res = conn.execute(assets.insert().values(
                name=a["name"],
                asset_type=a.get("type", "unknown"),
                criticality=a.get("criticality", "medium"),
                protected=bool(a.get("protected", False)),
                mac=a.get("mac"),
                hostname=a.get("hostname"),
                notes=a.get("notes"),
            ))
            asset_id = res.inserted_primary_key[0]
            count += 1
        else:
            asset_id = row[0]
        for b in a.get("bindings", []):
            _insert_binding(
                conn, asset_id, b["segment"], b["ip"],
                parse_ts(b["valid_from"]),
                parse_ts(b["valid_to"]) if b.get("valid_to") else None,
                b.get("source", INVENTORY_SOURCE),
                int(b.get("confidence", 80)))
    audit(conn, "replay", "inventory_loaded", "inventory", str(path),
          f"{count} ativos")
    return count


def insert_dhcp_observation(
    conn: Connection, line: dict, *, from_feed: bool = False,
) -> bool:
    """Persist a DHCP identity binding for replay or the laboratory feed."""
    mac = line.get("mac")
    asset_name = line.get("asset") or (
        mac if from_feed else line.get("hostname") or mac
    )
    if not asset_name:
        raise ValueError("DHCP observation requires an asset or MAC address")

    row = conn.execute(
        select(assets.c.id, assets.c.mac).where(assets.c.name == asset_name)
    ).first()
    if from_feed and mac:
        matches = conn.execute(
            select(assets.c.id, assets.c.mac).where(func.lower(assets.c.mac) == mac)
        ).all()
        if len(matches) > 1:
            raise ValueError("DHCP MAC matches more than one asset")
        match = matches[0] if matches else None
        if row and row.mac and row.mac.lower() != mac:
            raise ValueError("DHCP MAC does not match the named asset")
        if match and ((row and match.id != row.id) or (not row and line.get("asset"))):
            raise ValueError("DHCP MAC belongs to a different asset")
        row = row or match

    if row is None:
        result = conn.execute(assets.insert().values(
            name=asset_name,
            asset_type="unknown" if from_feed else line.get("type", "unknown"),
            criticality="medium" if from_feed else line.get("criticality", "medium"),
            mac=mac,
            hostname=line.get("hostname"),
        ))
        asset_id = result.inserted_primary_key[0]
    else:
        asset_id = row.id

    return _insert_binding(
        conn, asset_id, line["segment"], line["ip"],
        parse_ts(line["valid_from"]),
        parse_ts(line["valid_to"]) if line.get("valid_to") else None,
        DHCP_SOURCE if from_feed else line.get("source", DHCP_SOURCE),
        60 if from_feed else int(line.get("confidence", 60)),
    )


def load_dhcp(conn: Connection, path: Path) -> int:
    """Observacoes DHCP sinteticas viram bindings temporais IP->ativo.

    Formato por linha: {"mac":..., "hostname":..., "ip":..., "segment":...,
    "valid_from":..., "valid_to":...} e opcionalmente "asset": "nome".
    Se o ativo nao existir no inventario, e criado como 'unknown'.
    """
    count = 0
    for lineno, line in enumerate(_iter_jsonl(path), start=1):
        try:
            if insert_dhcp_observation(conn, line):
                count += 1
        except (KeyError, ValueError) as exc:
            audit(conn, "replay", "dhcp_line_skipped", "dhcp", f"{path}:{lineno}",
                  str(exc))
    audit(conn, "replay", "dhcp_loaded", "dhcp", str(path), f"{count} bindings")
    return count


def _iter_jsonl(path: Path) -> Iterable[dict]:
    for raw in Path(path).read_text().splitlines():
        raw = raw.strip()
        if raw and not raw.startswith("#"):
            yield json.loads(raw)


def _event_key(eve: dict, *, exact: bool = False) -> str:
    """ID de origem para deduplicar: flow_id + signature_id; fallback = hash."""
    flow = eve.get("flow_id")
    sig = (eve.get("alert") or {}).get("signature_id")
    if not exact and flow is not None and sig is not None:
        return f"{flow}:{sig}"
    return hashlib.sha1(json.dumps(eve, sort_keys=True).encode()).hexdigest()


def insert_eve_alert(
    conn: Connection, eve: dict, *, exact: bool = False, source: str = EVE_SOURCE
) -> int:
    """Insere um alerta EVE. O chamador controla a transacao."""
    alert = eve["alert"]
    result = conn.execute(observations.insert().values(
        source=source,
        source_event_id=_event_key(eve, exact=exact),
        observed_at=parse_ts(eve["timestamp"]),
        received_at=utcnow(),
        site=eve.get("site", "lab"),
        segment=eve.get("segment", "unknown"),
        src_ip=eve.get("src_ip"),
        dest_ip=eve.get("dest_ip"),
        dest_port=eve.get("dest_port"),
        proto=eve.get("proto"),
        signature=alert.get("signature", "?"),
        signature_id=str(alert.get("signature_id", "?")),
        severity=alert.get("severity"),
        raw=json.dumps(eve, sort_keys=True),
    ))
    return result.inserted_primary_key[0]


def eve_already_ingested(conn: Connection, eve: dict) -> bool:
    return conn.execute(select(observations.c.id).where(
        observations.c.source == EVE_SOURCE,
        observations.c.source_event_id.in_([_event_key(eve, exact=True), _event_key(eve)]),
        observations.c.raw == json.dumps(eve, sort_keys=True),
    )).first() is not None


def load_eve(conn: Connection, path: Path) -> IngestResult:
    """Ingere linhas EVE JSON do Suricata; guarda apenas alertas."""
    result = IngestResult()
    for lineno, eve in enumerate(_iter_jsonl(path), start=1):
        result.received += 1
        try:
            if eve.get("event_type") != "alert":
                result.skipped += 1
                continue
            # SAVEPOINT: no Postgres, uma duplicata nao aborta o replay.
            with conn.begin_nested():
                insert_eve_alert(conn, eve)
            result.ingested += 1
        except IntegrityError:
            result.deduplicated += 1
        except (KeyError, ValueError) as exc:
            result.skipped += 1
            result.errors.append(f"{path}:{lineno}: {exc}")
    audit(conn, "replay", "eve_loaded", "eve", str(path),
          f"{result.ingested} obs, {result.deduplicated} dup, "
          f"{result.skipped} skip")
    return result
