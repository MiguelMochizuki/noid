"""Notificacao Slack opt-in para incidentes recem-abertos (somente SOC).

Card sanitizado: id numerico do incidente, prioridade, instante de abertura
e texto fixo — nunca IP, hostname, evidencia ou assinatura. O token do bot
chega por NOID_SLACK_BOT_TOKEN e nunca e persistido, exportado ou registrado.

Env (tudo opcional; desligado por padrao):
  NOID_SLACK_ENABLED=1        liga a notificacao
  NOID_SLACK_CHANNEL          ID do canal privado de teste
  NOID_SLACK_BOT_TOKEN        token xoxb-... (nunca registrado)
  NOID_SLACK_DETAIL_URL       base https (ou http://localhost) opcional para
                              o link autenticado de detalhe do incidente
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import timedelta
from os import environ
from threading import Event
from urllib.parse import urlparse

import httpx
from sqlalchemy import or_, select
from sqlalchemy.engine import Connection, Engine

from .db import (
    audit,
    incidents,
    notification_deliveries,
    session,
    utcnow,
)

logger = logging.getLogger(__name__)

SLACK_API = "https://slack.com/api/chat.postMessage"
ACTOR = "noid:slack"
PRIORITIES = {"low", "medium", "high"}

# Claim abandonado alem deste prazo vira indeterminate (possivel envio sem
# confirmacao; nunca reenviado automaticamente).
CLAIM_STALE = timedelta(seconds=300)
RETRY_AFTER_DEFAULT = 60
MAX_ATTEMPTS = 5

# Erros ok:false do Slack para os quais o envio certamente nao aconteceu e
# pode ser reagendado com seguranca.
RETRYABLE_SLACK_ERRORS = {"ratelimited"}


@dataclass(frozen=True)
class SlackNotifier:
    """Configuracao do canal unico de teste, validada uma vez por boot."""

    channel: str
    token: str = field(repr=False)
    detail_base: str | None = None

    @classmethod
    def from_env(cls) -> SlackNotifier | None:
        if environ.get("NOID_SLACK_ENABLED") != "1":
            return None
        channel = environ.get("NOID_SLACK_CHANNEL", "").strip()
        token = environ.get("NOID_SLACK_BOT_TOKEN", "")
        detail = environ.get("NOID_SLACK_DETAIL_URL", "").strip() or None
        if re.fullmatch(r"[CG][A-Z0-9]{1,79}", channel) is None:
            raise ValueError("Invalid NOID_SLACK_CHANNEL")
        if re.fullmatch(r"xoxb-[A-Za-z0-9-]{5,}", token) is None:
            raise ValueError("Invalid NOID_SLACK_BOT_TOKEN")
        if detail is not None:
            _validate_detail_base(detail)
        return cls(channel=channel, token=token, detail_base=detail)


def _validate_detail_base(url: str) -> str:
    parsed = urlparse(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Invalid NOID_SLACK_DETAIL_URL")
    if parsed.scheme == "https" and parsed.hostname:
        return url
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1"):
        return url
    raise ValueError(
        "Invalid NOID_SLACK_DETAIL_URL (https or http://localhost only)")


def enqueue_delivery(conn: Connection, incident_id: int,
                     notifier: SlackNotifier) -> None:
    """Enfileira uma entrega por incidente+canal na transacao do chamador."""
    conn.execute(notification_deliveries.insert().values(
        incident_id=incident_id,
        channel=notifier.channel,
        status="pending",
        created_at=utcnow(),
    ))
    audit(conn, ACTOR, "slack_notification_enqueued", "incident",
          incident_id, notifier.channel)


def build_card(notifier: SlackNotifier, incident) -> dict:
    """Payload de chat.postMessage restrito ao allowlist de campos."""
    priority = incident.priority if incident.priority in PRIORITIES else "medium"
    opened = incident.opened_at.isoformat(timespec="seconds") + "Z"
    card = {
        "channel": notifier.channel,
        "unfurl_links": False,
        "unfurl_media": False,
        "text": (f"Noid security incident #{incident.id} opened "
                 f"(priority {priority})"),
        "blocks": [
            {"type": "header", "text": {
                "type": "plain_text",
                "text": "Noid — new security incident"}},
            {"type": "section", "fields": [
                {"type": "mrkdwn",
                 "text": f"*Incident*\n#{incident.id}"},
                {"type": "mrkdwn",
                 "text": f"*Priority*\n{priority}"},
                {"type": "mrkdwn",
                 "text": f"*Opened (UTC)*\n{opened}"},
            ]},
        ],
    }
    if notifier.detail_base is not None:
        url = notifier.detail_base.rstrip("/") + "/" + str(incident.id)
        card["blocks"].append({
            "type": "actions",
            "elements": [{"type": "button",
                          "text": {"type": "plain_text",
                                   "text": "Open incident detail"},
                          "url": url}],
        })
    return card


# --------------------------------------------------------------------------
# Remetente: claim atomico, HTTP fora de transacao/lock, classificacao.
# --------------------------------------------------------------------------

def recover_abandoned(conn: Connection) -> int:
    """Claims antigos sem desfecho viram indeterminate — nunca reenviados."""
    cutoff = utcnow() - CLAIM_STALE
    stale = conn.execute(
        select(notification_deliveries.c.id, notification_deliveries.c.incident_id).where(
            notification_deliveries.c.status == "claimed",
            notification_deliveries.c.claimed_at < cutoff,
        )).all()
    recovered = 0
    for row in stale:
        updated = conn.execute(notification_deliveries.update().where(
            notification_deliveries.c.id == row.id,
            notification_deliveries.c.status == "claimed",
            notification_deliveries.c.claimed_at < cutoff,
        ).values(status="indeterminate", last_error="claim_expired"))
        if updated.rowcount == 1:
            recovered += 1
            audit(conn, ACTOR, "slack_notification_indeterminate",
                  "incident", row.incident_id, "claim_expired")
    return recovered


def claim_next(conn: Connection, channel: str):
    """Reserva atomica: so um remetente ganha o UPDATE status->claimed."""
    now = utcnow()
    job = conn.execute(
        select(notification_deliveries).where(
            notification_deliveries.c.channel == channel,
            or_(notification_deliveries.c.status.in_(("pending", "claimed")),
                notification_deliveries.c.next_attempt_at > now),
        ).order_by(notification_deliveries.c.id).limit(1)
    ).first()
    if job is None or job.status != "pending":
        return None
    if job.next_attempt_at is not None and job.next_attempt_at > now:
        return None
    claimed = conn.execute(notification_deliveries.update().where(
        notification_deliveries.c.id == job.id,
        notification_deliveries.c.status == "pending",
        notification_deliveries.c.attempts == job.attempts,
    ).values(status="claimed", claimed_at=utcnow(),
             attempts=job.attempts + 1))
    return job if claimed.rowcount == 1 else None


@dataclass(frozen=True)
class Outcome:
    kind: str          # sent | retry | failed | indeterminate
    detail: str = ""
    retry_after: int = 0
    channel: str | None = None
    ts: str | None = None


def _retry_after(resp: httpx.Response) -> int:
    try:
        return min(2_147_483_647, max(1, int(resp.headers.get("Retry-After", ""))))
    except ValueError:
        return RETRY_AFTER_DEFAULT


def send_card(notifier: SlackNotifier, client: httpx.Client,
              card: dict) -> Outcome:
    """Um POST ao Slack. Classifica desfecho sem jamais expor o token."""
    try:
        resp = client.post(
            SLACK_API, json=card,
            headers={"Authorization": f"Bearer {notifier.token}"})
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
        return Outcome("retry", "connection_unavailable", retry_after=30)
    except httpx.TimeoutException:
        # Timeout apos write e ambiguo: o Slack pode ter recebido.
        return Outcome("indeterminate", "request_timeout")
    except httpx.HTTPError:
        return Outcome("indeterminate", "transport_error")

    if resp.status_code == 429:
        return Outcome("retry", "http_429", retry_after=_retry_after(resp))
    if resp.status_code >= 500:
        return Outcome("indeterminate", f"http_{resp.status_code}")
    if resp.status_code != 200:
        return Outcome("failed", f"http_{resp.status_code}")

    try:
        body = resp.json()
    except ValueError:
        return Outcome("indeterminate", "invalid_response")
    if not isinstance(body, dict):
        return Outcome("indeterminate", "invalid_response")
    if body.get("ok") is True:
        channel, ts = body.get("channel"), body.get("ts")
        if channel != notifier.channel or not isinstance(ts, str) or not re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,18}", ts):
            return Outcome("indeterminate", "unconfirmed_message")
        return Outcome("sent", channel=channel, ts=ts)
    error = body.get("error")
    if isinstance(error, str) and error in RETRYABLE_SLACK_ERRORS:
        return Outcome("retry", error, retry_after=_retry_after(resp))
    if body.get("ok") is False and error in ("invalid_auth", "not_authed", "channel_not_found", "not_in_channel", "missing_scope"):
        return Outcome("failed", error)
    return Outcome("indeterminate", "unconfirmed_response")


def _settle(conn: Connection, job, outcome: Outcome) -> None:
    status = outcome.kind
    detail = outcome.detail
    next_attempt = None
    if outcome.kind == "sent":
        detail = f"channel={job.channel} ts={outcome.ts}"
    elif outcome.kind == "retry":
        next_attempt = utcnow() + timedelta(seconds=outcome.retry_after)
        if job.attempts + 1 < MAX_ATTEMPTS:
            status = "pending"
        else:
            status = "failed"
            detail = "attempts_exhausted"
    updated = conn.execute(notification_deliveries.update().where(
        notification_deliveries.c.id == job.id,
        notification_deliveries.c.status == "claimed",
        notification_deliveries.c.attempts == job.attempts + 1,
    ).values(status=status, claimed_at=None, next_attempt_at=next_attempt,
             slack_ts=outcome.ts, last_error=None if status == "sent" else detail))
    if updated.rowcount == 1:
        event = "retry" if status == "pending" else status
        audit(conn, ACTOR, f"slack_notification_{event}", "incident",
              job.incident_id, detail)


def drain_once(engine: Engine, notifier: SlackNotifier,
               client: httpx.Client) -> int:
    """Processa uma entrega: claim (tx curta), HTTP solto, desfecho (tx)."""
    with session(engine) as conn:
        recover_abandoned(conn)
        job = claim_next(conn, notifier.channel)
        incident = None
        if job is not None:
            incident = conn.execute(select(incidents).where(
                incidents.c.id == job.incident_id)).one()
    if job is None:
        return 0
    outcome = send_card(notifier, client, build_card(notifier, incident))
    with session(engine) as conn:
        _settle(conn, job, outcome)
    return 1


def run_slack_sender(engine: Engine, notifier: SlackNotifier, stop: Event,
                     client_factory=None) -> None:
    """Laco independente do worker: so toca HTTP depois do commit do claim."""
    factory = client_factory or (lambda: httpx.Client(timeout=10.0, trust_env=False))
    with factory() as client:
        while not stop.is_set():
            try:
                while not stop.is_set() and drain_once(engine, notifier, client):
                    pass
            except Exception:
                logger.error("Slack sender pass failed")
            stop.wait(0.5)
