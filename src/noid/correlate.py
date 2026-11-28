"""Correlacao: resolve IP+segmento+instante em ativo e agrupa em incidentes.

IP sozinho nao identifica: ele muda (DHCP) e pode se repetir entre segmentos.
A resolucao usa bindings temporais; duas identidades possiveis vao p/ revisao.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import and_, or_, select
from sqlalchemy.engine import Connection

from .db import (
    assets,
    audit,
    bindings,
    event_jobs,
    incident_evidence,
    incidents,
    observations,
    utcnow,
)
from .slack import SlackNotifier, enqueue_delivery

RULE_VERSION = "rules-v1"

PRIORITY_BY_SEVERITY = {1: "high", 2: "medium", 3: "low"}
CRITICALITY_BOOST = {"critical": 2, "high": 1, "medium": 0, "low": 0}
PRIORITY_ORDER = ["low", "medium", "high"]


@dataclass
class Resolution:
    kind: str  # resolved | ambiguous | unknown
    asset_id: int | None = None
    asset_name: str | None = None
    candidates: list[str] | None = None


def resolve_asset(conn: Connection, ip: str, segment: str,
                  at: datetime) -> Resolution:
    """Qual ativo ocupava (ip, segment) no instante `at`?

    Empates entre ativos distintos => ambiguidade, nunca palpite.
    """
    rows = conn.execute(
        select(bindings, assets.c.name)
        .join(assets, bindings.c.asset_id == assets.c.id)
        .where(
            and_(
                bindings.c.ip == ip,
                bindings.c.segment == segment,
                bindings.c.valid_from <= at,
                or_(bindings.c.valid_to.is_(None),
                    bindings.c.valid_to > at),
            )
        )
        .order_by(bindings.c.confidence.desc())
    ).all()
    by_asset: dict[int, str] = {}
    for row in rows:
        by_asset.setdefault(row.asset_id, row.name)
    if not by_asset:
        return Resolution(kind="unknown")
    if len(by_asset) > 1:
        return Resolution(kind="ambiguous",
                          candidates=sorted(by_asset.values()))
    asset_id, name = next(iter(by_asset.items()))
    return Resolution(kind="resolved", asset_id=asset_id, asset_name=name)


def _find_open_incident(conn: Connection, subject_key: str,
                        signature_id: str):
    return conn.execute(
        select(incidents).where(
            and_(
                incidents.c.subject_key == subject_key,
                incidents.c.signature_id == signature_id,
                incidents.c.status.in_(["open", "contained"]),
            )
        )
    ).first()


def _priority(severity: int | None, criticality: str | None) -> str:
    base = PRIORITY_BY_SEVERITY.get(severity or 2, "medium")
    boost = CRITICALITY_BOOST.get(criticality or "medium", 0)
    idx = min(PRIORITY_ORDER.index(base) + boost,
              len(PRIORITY_ORDER) - 1)
    return PRIORITY_ORDER[idx]


def _reason(signature: str, dest_ip: str | None, dest_port: int | None,
            asset_name: str | None, segment: str, count: int) -> str:
    dest = f"{dest_ip}:{dest_port}" if dest_port else (dest_ip or "?")
    who = f"ativo {asset_name}" if asset_name else "origem sem ativo"
    return (
        f"{signature}: {who} no segmento {segment} iniciou trafego para "
        f"{dest} ({count} evento{'s' if count != 1 else ''} na janela)."
    )


def attach_observation(conn: Connection, obs, notifier: SlackNotifier | None = None) -> int:
    """Correlaciona uma observacao com o incidente aberto correto."""
    res = resolve_asset(conn, obs.src_ip, obs.segment, obs.observed_at)

    if res.kind == "resolved":
        subject_key = f"asset:{res.asset_id}"
        needs_review, review_reason = False, None
        asset_name = res.asset_name
    elif res.kind == "ambiguous":
        subject_key = f"ambiguous:{obs.segment}:{obs.src_ip}"
        needs_review = True
        review_reason = "identidade ambigua: " + ", ".join(res.candidates)
        asset_name = None
    else:
        subject_key = f"unknown:{obs.segment}:{obs.src_ip}"
        needs_review = True
        review_reason = "ativo nao identificado para este IP/segmento"
        asset_name = None

    criticality = None
    if res.asset_id is not None:
        row = conn.execute(
            select(assets.c.criticality).where(assets.c.id == res.asset_id)
        ).first()
        criticality = row[0] if row else None

    incident = _find_open_incident(conn, subject_key, obs.signature_id)
    if incident is None:
        result = conn.execute(incidents.insert().values(
            subject_key=subject_key,
            asset_id=res.asset_id,
            segment=obs.segment,
            src_ip=obs.src_ip,
            signature=obs.signature or "?",
            signature_id=obs.signature_id or "?",
            rule_version=RULE_VERSION,
            status="open",
            needs_review=needs_review,
            review_reason=review_reason,
            priority=_priority(obs.severity, criticality),
            reason=_reason(obs.signature, obs.dest_ip, obs.dest_port,
                           asset_name, obs.segment, 1),
            window_start=obs.observed_at,
            window_end=obs.observed_at,
            opened_at=utcnow(),
        ))
        incident_id = result.inserted_primary_key[0]
        audit(conn, "noid", "incident_opened", "incident", incident_id,
              review_reason or obs.signature)
        if notifier is not None:
            enqueue_delivery(conn, incident_id, notifier)
    else:
        incident_id = incident.id
        evidence_count = conn.execute(
            select(incident_evidence.c.observation_id).where(
                incident_evidence.c.incident_id == incident_id)
        ).all()
        count = len(evidence_count) + 1
        conn.execute(incidents.update()
                     .where(incidents.c.id == incident_id)
                     .values(
                         window_start=min(incident.window_start,
                                          obs.observed_at),
                         window_end=max(incident.window_end,
                                        obs.observed_at),
                         needs_review=incident.needs_review or needs_review,
                         review_reason=incident.review_reason or review_reason,
                         reason=_reason(incident.signature, obs.dest_ip,
                                        obs.dest_port, asset_name,
                                        obs.segment, count)))
        audit(conn, "noid", "evidence_attached", "incident", incident_id,
              f"obs {obs.id}")

    conn.execute(incident_evidence.insert().values(
        incident_id=incident_id, observation_id=obs.id))
    return incident_id


def correlate_pending(conn: Connection) -> int:
    """Correlaciona observacoes ainda nao ligadas a incidente."""
    linked = select(incident_evidence.c.observation_id)
    pending = conn.execute(
        select(observations).where(
            observations.c.id.not_in(linked),
            observations.c.id.not_in(select(event_jobs.c.observation_id)),
        )
        .order_by(observations.c.observed_at)
    ).all()
    for obs in pending:
        attach_observation(conn, obs)
    return len(pending)
