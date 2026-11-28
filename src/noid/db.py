"""Persistencia do Noid.

SQLAlchemy Core com SQL portavel: SQLite e o banco padrao local e tambem
roda os testes; PostgreSQL e o caminho do piloto (docker compose) via
NOID_DATABASE_URL.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.engine import Connection, Engine

DEFAULT_URL = "sqlite:///./noid-lab.db"


def utcnow() -> datetime:
    """Agora em UTC, naive (comparacoes portateis entre dialetos)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def database_url() -> str:
    return os.environ.get("NOID_DATABASE_URL", DEFAULT_URL)


def make_engine(url: str | None = None) -> Engine:
    return create_engine(url or database_url(), future=True)


metadata = MetaData()

assets = Table(
    "assets",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String(120), nullable=False, unique=True),
    Column("asset_type", String(60), nullable=False),
    Column("criticality", String(20), nullable=False, default="medium"),
    Column("protected", Boolean, nullable=False, default=False),
    Column("mac", String(32)),
    Column("hostname", String(120)),
    Column("notes", Text),
)

# Identidade temporal: IP+segmento so vale dentro do intervalo.
bindings = Table(
    "bindings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("asset_id", Integer, ForeignKey("assets.id"), nullable=False),
    Column("segment", String(60), nullable=False),
    Column("ip", String(45), nullable=False),
    Column("valid_from", DateTime, nullable=False),
    Column("valid_to", DateTime),
    Column("source", String(40), nullable=False),  # dhcp | inventory | static
    Column("confidence", Integer, nullable=False, default=50),
)

# Uma linha por evento recebido; dedup por (source, source_event_id).
observations = Table(
    "observations",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("source", String(40), nullable=False),
    Column("source_event_id", String(120), nullable=False),
    Column("observed_at", DateTime, nullable=False),
    Column("received_at", DateTime, nullable=False),
    Column("site", String(60), nullable=False, default="lab"),
    Column("segment", String(60), nullable=False),
    Column("src_ip", String(45)),
    Column("dest_ip", String(45)),
    Column("dest_port", Integer),
    Column("proto", String(10)),
    Column("signature", String(255)),
    Column("signature_id", String(40)),
    Column("severity", Integer),
    Column("raw", Text),
    UniqueConstraint("source", "source_event_id", name="uq_obs_dedup"),
)

# Registros de fluxo (NetFlow/IPFIX/conn) recebidos do sensor de trafego.
# Dedup por (source, flow_key); os detectores leem esta tabela em janelas.
flows = Table(
    "flows",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("source", String(40), nullable=False),
    Column("flow_key", String(64), nullable=False),
    Column("observed_at", DateTime, nullable=False),
    Column("received_at", DateTime, nullable=False),
    Column("site", String(60), nullable=False, default="lab"),
    Column("segment", String(60), nullable=False, default="unknown"),
    Column("src_ip", String(45), nullable=False),
    Column("src_port", Integer),
    Column("dst_ip", String(45), nullable=False),
    Column("dst_port", Integer),
    Column("proto", String(10)),
    Column("packets", Integer),
    Column("bytes", BigInteger),
    Column("duration_s", Float),
    Column("direction", String(10)),
    Column("dst_scope", String(10)),
    Column("dst_country", String(8)),
    Column("dst_asn_org", String(120)),
    Column("is_iot", Boolean),
    Column("device_id", String(40)),
    Column("raw", Text),
    UniqueConstraint("source", "flow_key", name="uq_flow_dedup"),
)

incidents = Table(
    "incidents",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("subject_key", String(120), nullable=False),
    Column("asset_id", Integer, ForeignKey("assets.id")),
    Column("segment", String(60), nullable=False),
    Column("src_ip", String(45), nullable=False),
    Column("signature", String(255), nullable=False),
    Column("signature_id", String(40), nullable=False),
    Column("rule_version", String(20), nullable=False, default="rules-v1"),
    Column("status", String(20), nullable=False, default="open"),
    # open | contained | resolved
    Column("needs_review", Boolean, nullable=False, default=False),
    Column("review_reason", String(255)),
    Column("priority", String(10), nullable=False, default="medium"),
    Column("reason", Text, nullable=False, default=""),
    Column("triage_status", String(20), nullable=False, default="pending"),
    # pending | rules_only | model_unavailable | ok | failed
    Column("triage_json", Text),
    Column("window_start", DateTime, nullable=False),
    Column("window_end", DateTime, nullable=False),
    Column("opened_at", DateTime, nullable=False),
)

incident_evidence = Table(
    "incident_evidence",
    metadata,
    Column("incident_id", Integer, ForeignKey("incidents.id"), primary_key=True),
    Column("observation_id", Integer, ForeignKey("observations.id"), primary_key=True),
)

approvals = Table(
    "approvals",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("incident_id", Integer, ForeignKey("incidents.id"), nullable=False),
    Column("operator", String(80), nullable=False),
    Column("action", String(20), nullable=False, default="contain"),
    Column("target_asset_id", Integer, ForeignKey("assets.id"), nullable=False),
    Column("target_ip", String(45), nullable=False),
    Column("scope_segment", String(60), nullable=False),
    Column("ttl_seconds", Integer, nullable=False),
    Column("valid_until", DateTime, nullable=False),
    Column("idempotency_key", String(120), nullable=False, unique=True),
    Column("created_at", DateTime, nullable=False),
)

ACTION_STATUSES = (
    "pending",      # registrada, aguardando execucao/retentativa
    "applied",      # conector confirmou escrita
    "verified",     # leitura do estado confirmou a regra
    "reverting",    # reversao em andamento
    "reverted",     # reversao confirmada
    "indeterminate",  # timeout sem confirmacao de estado
    "blocked",      # identidade/politica impediu a execucao
    "failed",       # conector recusou
)

actions = Table(
    "actions",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("incident_id", Integer, ForeignKey("incidents.id"), nullable=False),
    Column("approval_id", Integer, ForeignKey("approvals.id")),
    Column("kind", String(10), nullable=False),  # contain | revert
    Column("status", String(20), nullable=False, default="pending"),
    Column("connector_rule_id", String(80)),
    Column("attempts", Integer, nullable=False, default=0),
    Column("last_error", String(255)),
    Column("observed_state", Text),
    Column("reverts_action_id", Integer, ForeignKey("actions.id")),
    Column("expires_at", DateTime),
    Column("created_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
)

action_reviews = Table(
    "action_reviews", metadata,
    Column("action_id", Integer, ForeignKey("actions.id"), primary_key=True),
    Column("operator", String(80), nullable=False),
    Column("at", DateTime, nullable=False, default=utcnow),
)

action_events = Table(
    "action_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("action_id", Integer, ForeignKey("actions.id"), nullable=False),
    Column("at", DateTime, nullable=False),
    Column("event", String(60), nullable=False),
    Column("detail", Text),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("at", DateTime, nullable=False),
    Column("actor", String(80), nullable=False),
    Column("event", String(60), nullable=False),
    Column("entity", String(40), nullable=False),
    Column("entity_id", String(60), nullable=False),
    Column("detail", Text),
)

# Estado "do firewall" mantido pelo conector simulado — consultavel pelo painel,
# pela CLI e pelos testes. Nao reflete trafego real.
connector_state = Table(
    "connector_state",
    metadata,
    Column("rule_id", String(80), primary_key=True),
    Column("segment", String(60), nullable=False),
    Column("ip", String(45), nullable=False),
    Column("action", String(20), nullable=False),
    Column("applied_at", DateTime, nullable=False),
    Column("applied_by", String(80), nullable=False),
    Column("valid_until", DateTime),
    Column("note", String(255)),
)

# Knobs do simulador, compartilhados entre CLI e processo do painel.
sim_control = Table(
    "sim_control",
    metadata,
    Column("key", String(40), primary_key=True),
    Column("value", String(120), nullable=False),
)


def init_db(engine: Engine) -> None:
    metadata.create_all(engine)


@contextmanager
def session(engine: Engine):
    """Transacao curta: commit ao sair, rollback em excecao."""
    with engine.connect() as conn:
        with conn.begin():
            yield conn


def audit(conn: Connection, actor: str, event: str, entity: str,
          entity_id: object, detail: str | None = None) -> None:
    conn.execute(audit_log.insert().values(
        at=utcnow(), actor=actor, event=event, entity=entity,
        entity_id=str(entity_id), detail=detail,
    ))


def action_event(conn: Connection, action_id: int, event: str,
                 detail: str | None = None) -> None:
    conn.execute(action_events.insert().values(
        action_id=action_id, at=utcnow(), event=event, detail=detail,
    ))
    audit(conn, "noid", event, "action", action_id, detail)


deployment = Table(
    "deployment", metadata,
    Column("id", Integer, primary_key=True),
    Column("site", String(60), nullable=False),
)

event_jobs = Table(
    "event_jobs", metadata,
    Column("observation_id", Integer, ForeignKey("observations.id"), primary_key=True),
    Column("incident_id", Integer, ForeignKey("incidents.id")),
    Column("completed_at", DateTime),
    Column("attempts", Integer, nullable=False, default=0),
    Column("failed", Boolean, nullable=False, default=False),
)

dhcp_receipts = Table(
    "dhcp_receipts", metadata,
    Column("id", Integer, primary_key=True),
    Column("key", String(64), nullable=False, unique=True),
)


# Entregas de notificacao: uma linha por (incidente, canal), criada na mesma
# transacao que abre o incidente. O remetente roda fora de qualquer transacao
# ou lock de ingresso.
notification_deliveries = Table(
    "notification_deliveries", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("incident_id", Integer, ForeignKey("incidents.id"), nullable=False),
    Column("channel", String(80), nullable=False),
    Column("status", String(20), nullable=False, default="pending"),
    Column("slack_ts", String(40)),
    Column("attempts", Integer, nullable=False, default=0),
    Column("claimed_at", DateTime),
    Column("next_attempt_at", DateTime),
    Column("last_error", String(120)),
    Column("created_at", DateTime, nullable=False),
    UniqueConstraint("incident_id", "channel",
                     name="uq_notification_incident_channel"),
)

connector_deployment = Table(
    "connector_deployment", metadata,
    Column("id", Integer, primary_key=True),
    Column("mode", String(90), nullable=False),
)

# Uma execucao do agente por incidente: modo (llm | regras), decisao, acao
# disparada, passo a passo das ferramentas e o BO (registro interno).
agent_runs = Table(
    "agent_runs", metadata,
    Column("incident_id", Integer, ForeignKey("incidents.id"), primary_key=True),
    Column("status", String(20), nullable=False),  # running | done | failed
    Column("mode", String(20)),
    Column("decision", String(20)),  # contido | sinalizado | monitorar | revisao_humana
    Column("action_id", Integer, ForeignKey("actions.id")),
    Column("steps_json", Text),
    Column("bo_json", Text),
    Column("error", Text),
    Column("created_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
)
