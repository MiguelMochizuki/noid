"""Ciclo de vida das acoes: aprovacao -> revalidacao -> execucao -> verificacao
-> reversao, com auditoria em cada passo.

Regras do piloto (RFC): aprovacao explicita com alvo, escopo e validade;
revalidar identidade antes de agir; em timeout, consultar estado antes de
repetir; ativos protegidos e identidade ambigua nao executam.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta
from os import getenv

from sqlalchemy import select
from sqlalchemy.engine import Connection, Engine

from .connector import ConnectorError, ConnectorTimeout, SimConnector
from .correlate import resolve_asset
from .db import (
    action_event,
    action_events,
    actions,
    approvals,
    assets,
    audit,
    incidents,
    session,
    utcnow,
)
from .nft_connector import NftConnector

MAX_ATTEMPTS = 3
ACTIVE_CONTAIN = ("pending", "applied", "verified", "reverting")
REVERT_RETRY_DELAY = timedelta(seconds=5)


class PolicyError(Exception):
    pass


@dataclass
class Outcome:
    ok: bool
    action_id: int | None = None
    status: str | None = None
    detail: str | None = None


def _set(conn: Connection, action_id: int, **values) -> None:
    values["updated_at"] = utcnow()
    conn.execute(actions.update()
                 .where(actions.c.id == action_id).values(**values))


def containment_paused() -> bool:
    value = getenv("NOID_PAUSE_CONTAINMENT", "0")
    if value not in ("0", "1"):
        raise ValueError("NOID_PAUSE_CONTAINMENT must be 0 or 1")
    return value == "1"


def approve(conn: Connection, incident_id: int, operator: str,
            ttl_seconds: int, idempotency_key: str) -> int:
    """Registra aprovacao explicita (alvo, escopo, validade) + acao pendente.

    Persistidas juntas: se o processo cair, o reconciliador retoma.
    """
    if not operator:
        raise PolicyError("operador obrigatorio")
    existing = conn.execute(
        select(approvals).where(
            approvals.c.idempotency_key == idempotency_key)
    ).first()
    if existing:
        if existing.incident_id != incident_id:
            raise PolicyError("Idempotency key already used for another incident")
        audit(conn, operator, "approval_deduplicated", "approval",
              existing.id, idempotency_key)
        return existing.id

    if containment_paused():
        raise PolicyError("containment is paused")

    inc = conn.execute(
        select(incidents).where(incidents.c.id == incident_id)).first()
    if inc is None:
        raise PolicyError(f"incidente {incident_id} inexistente")
    if inc.needs_review:
        raise PolicyError(f"incidente exige revisao: {inc.review_reason}")
    if inc.asset_id is None:
        raise PolicyError("incidente sem ativo resolvido")
    asset = conn.execute(
        select(assets).where(assets.c.id == inc.asset_id)).first()
    if asset.protected:
        raise PolicyError(f"ativo protegido: {asset.name}")

    now = utcnow()
    res = conn.execute(approvals.insert().values(
        incident_id=incident_id, operator=operator, action="contain",
        target_asset_id=asset.id, target_ip=inc.src_ip,
        scope_segment=inc.segment, ttl_seconds=ttl_seconds,
        valid_until=now + timedelta(seconds=ttl_seconds),
        idempotency_key=idempotency_key, created_at=now))
    approval_id = res.inserted_primary_key[0]
    audit(conn, operator, "approved", "approval", approval_id,
          f"incidente {incident_id}, alvo {inc.src_ip}/{inc.segment}, "
          f"ttl {ttl_seconds}s")

    res = conn.execute(actions.insert().values(
        incident_id=incident_id, approval_id=approval_id, kind="contain",
        status="pending", attempts=0, expires_at=now +
        timedelta(seconds=ttl_seconds), created_at=now, updated_at=now))
    action_id = res.inserted_primary_key[0]
    action_event(conn, action_id, "registered",
                 f"aprovacao {approval_id} por {operator}")
    return approval_id


def _check_single_active(conn: Connection, action, ip: str,
                         segment: str) -> str | None:
    """Uma acao por vez para o mesmo alvo."""
    rows = conn.execute(
        select(actions).where(
            actions.c.id != action.id,
            actions.c.kind == "contain",
            actions.c.status.in_(ACTIVE_CONTAIN))
    ).all()
    for other in rows:
        ap = conn.execute(
            select(approvals).where(approvals.c.id == other.approval_id)
        ).first()
        if not (ap and ap.target_ip == ip and ap.scope_segment == segment):
            continue
        # A mais antiga prossegue; qualquer aplicada/verificada vence.
        if other.id < action.id or other.status in ("applied", "verified", "reverting"):
            return f"outra acao ativa ({other.id}) para {ip}/{segment}"
    return None


def _query_settles(conn: Connection, connector: SimConnector, action,
                   approval) -> bool:
    """Consulta o estado antes de repetir: regra ja esta la?"""
    rules = connector.query(approval.target_ip, approval.scope_segment)
    rule = next((r for r in rules if r["action"] == "contain"
                 and r["applied_by"] == f"noid:action-{action.id}"), None)
    if rule is not None:
        _set(conn, action.id, status="applied",
             connector_rule_id=rule["rule_id"],
             observed_state=json.dumps(rules, default=str))
        action_event(conn, action.id, "applied_by_state_query",
                     "estado consultado confirmou a regra")
        return True
    return False


def _remove_unrecorded_rule(connector, action, approval) -> None:
    if isinstance(connector, NftConnector):
        rule_id = connector.owned_rule_id(
            approval.target_ip, approval.scope_segment, action.id)
        if rule_id is not None:
            connector.remove(rule_id)


def execute_contain(conn: Connection, action_id: int,
                    connector: SimConnector) -> Outcome:
    action = conn.execute(
        select(actions).where(actions.c.id == action_id)).first()
    if action is None:
        raise KeyError(f"acao {action_id} inexistente")
    if action.status in ("applied", "verified", "reverted"):
        return Outcome(ok=True, action_id=action_id, status=action.status)
    if containment_paused():
        return Outcome(ok=False, action_id=action_id, status=action.status,
                       detail="containment is paused")
    approval = conn.execute(
        select(approvals).where(approvals.c.id == action.approval_id)
    ).first()
    inc = conn.execute(
        select(incidents).where(incidents.c.id == action.incident_id)
    ).first()

    if approval.valid_until <= utcnow():
        _remove_unrecorded_rule(connector, action, approval)
        _set(conn, action.id, status="blocked", last_error="aprovacao expirada")
        action_event(conn, action.id, "blocked_expired", "aprovacao expirada")
        return Outcome(ok=False, action_id=action_id, status="blocked")

    # Revalida identidade no instante da execucao (RFC: evita bloquear o
    # novo ocupante de um IP realocado).
    res = resolve_asset(conn, approval.target_ip, approval.scope_segment,
                        utcnow())
    if res.kind != "resolved" or res.asset_id != approval.target_asset_id:
        _remove_unrecorded_rule(connector, action, approval)
        _set(conn, action.id, status="blocked",
             last_error="vinculo IP->ativo mudou ou esta ambiguo")
        action_event(conn, action.id, "blocked_identity",
                     f"resolucao atual: {res.kind} {res.candidates or ''}")
        conn.execute(incidents.update()
                     .where(incidents.c.id == inc.id)
                     .values(needs_review=True,
                             review_reason="identidade mudou apos aprovacao"))
        return Outcome(ok=False, action_id=action_id, status="blocked",
                       detail="identidade mudou; incidente foi p/ revisao")

    asset = conn.execute(
        select(assets).where(assets.c.id == approval.target_asset_id)
    ).first()
    if asset.protected:
        _remove_unrecorded_rule(connector, action, approval)
        _set(conn, action.id, status="blocked",
             last_error="ativo protegido")
        action_event(conn, action.id, "blocked_protected", asset.name)
        return Outcome(ok=False, action_id=action_id, status="blocked",
                       detail=f"ativo protegido: {asset.name}")

    conflict = _check_single_active(conn, action, approval.target_ip,
                                    approval.scope_segment)
    if conflict:
        _remove_unrecorded_rule(connector, action, approval)
        _set(conn, action.id, status="blocked", last_error=conflict)
        action_event(conn, action.id, "blocked_conflict", conflict)
        return Outcome(ok=False, action_id=action_id, status="blocked",
                       detail=conflict)

    # Retentativa: consulta estado antes de aplicar de novo.
    if action.attempts > 0:
        if _query_settles(conn, connector, action, approval):
            verified = verify(conn, action_id, connector)
            return Outcome(ok=verified, action_id=action_id,
                           status="verified" if verified else "applied")

    _set(conn, action.id, attempts=action.attempts + 1)
    try:
        rule_id = connector.apply(
            ip=approval.target_ip, segment=approval.scope_segment,
            action="contain", applied_by=f"noid:action-{action.id}",
            valid_until=approval.valid_until,
            note=f"incidente {inc.id}: {inc.signature}")
        _set(conn, action.id, status="applied", connector_rule_id=rule_id)
        action_event(conn, action.id, "applied", f"regra {rule_id}")
    except ConnectorTimeout as exc:
        action_event(conn, action.id, "timeout", str(exc))
        # Timeout: consultar estado antes de repetir (RFC).
        if _query_settles(conn, connector, action, approval):
            verified = verify(conn, action_id, connector)
            return Outcome(ok=verified, action_id=action_id,
                           status="verified" if verified else "applied")
        if action.attempts + 1 >= MAX_ATTEMPTS:
            _set(conn, action.id, status="indeterminate",
                 last_error=str(exc))
            action_event(conn, action.id, "indeterminate",
                         "timeout sem confirmacao apos tentativas")
            return Outcome(ok=False, action_id=action_id,
                           status="indeterminate", detail=str(exc))
        _set(conn, action.id, last_error=str(exc))
        action_event(conn, action.id, "retry_pending",
                     f"tentativa {action.attempts + 1}/{MAX_ATTEMPTS}")
        return Outcome(ok=False, action_id=action_id, status="pending",
                       detail=str(exc))
    except ConnectorError as exc:
        _set(conn, action.id, status="failed", last_error=str(exc))
        action_event(conn, action.id, "failed", str(exc))
        return Outcome(ok=False, action_id=action_id, status="failed",
                       detail=str(exc))

    verified = verify(conn, action_id, connector)
    return Outcome(ok=verified, action_id=action_id,
                   status="verified" if verified else "applied")


def verify(conn: Connection, action_id: int,
           connector: SimConnector) -> bool:
    """Leitura do controle confirma a regra aplicada (efeito no trafego fica
    para o laboratorio — regra presente != efeito comprovado)."""
    action = conn.execute(
        select(actions).where(actions.c.id == action_id)).first()
    approval = conn.execute(
        select(approvals).where(approvals.c.id == action.approval_id)
    ).first()
    rules = connector.query(approval.target_ip, approval.scope_segment)
    _set(conn, action.id, observed_state=json.dumps(rules, default=str))
    if any(r["rule_id"] == action.connector_rule_id for r in rules):
        _set(conn, action.id, status="verified")
        action_event(conn, action.id, "verified",
                     "regra presente no estado consultado")
        conn.execute(incidents.update()
                     .where(incidents.c.id == action.incident_id)
                     .values(status="contained"))
        audit(conn, "noid", "incident_contained", "incident",
              action.incident_id, f"acao {action.id}")
        return True
    action_event(conn, action.id, "verify_pending",
                 "regra ainda nao consta no estado consultado")
    return False


def open_native_reversals():
    contain = actions.alias("reverting_containment")
    return select(actions).where(
        actions.c.kind == "revert",
        actions.c.status.in_(("pending", "indeterminate")),
        select(contain.c.id).where(
            contain.c.id == actions.c.reverts_action_id,
            contain.c.status == "reverting",
        ).exists(),
    )


def register_revert(conn: Connection, incident_id: int, operator: str,
                    connector: SimConnector | NftConnector,
                    *, contain_id: int | None = None):
    if isinstance(connector, NftConnector):
        existing = conn.execute(open_native_reversals().where(
            actions.c.incident_id == incident_id,
            actions.c.reverts_action_id == contain_id if contain_id is not None else True,
        ).order_by(actions.c.id.desc()).limit(1)).first()
        if existing is not None:
            if contain_id is None:
                audit(conn, operator, "revert_retry_requested", "action", existing.id,
                      f"contencao {existing.reverts_action_id}")
            return existing.id, None

    contain = conn.execute(
        select(actions).where(
            actions.c.incident_id == incident_id,
            actions.c.kind == "contain",
            actions.c.status.in_(["applied", "verified"]),
            actions.c.id == contain_id if contain_id is not None else True)
        .order_by(actions.c.id.desc())
    ).first()
    if contain is None and isinstance(connector, NftConnector):
        # The write can survive a rollback of the SQL verification transaction.
        pending = conn.execute(
            select(actions, approvals.c.target_ip, approvals.c.scope_segment)
            .join(approvals, actions.c.approval_id == approvals.c.id)
            .where(actions.c.incident_id == incident_id, actions.c.kind == "contain",
                   actions.c.status.in_(("pending", "indeterminate")),
                   actions.c.id == contain_id if contain_id is not None else True)
            .order_by(actions.c.id.desc())
        ).all()
        for candidate in pending:
            rule_id = connector.owned_rule_id(
                candidate.target_ip, candidate.scope_segment, candidate.id)
            if rule_id is not None:
                _set(conn, candidate.id, status="applied", connector_rule_id=rule_id)
                contain = conn.execute(
                    select(actions).where(actions.c.id == candidate.id)).one()
                break
    if contain is None:
        raise PolicyError("nenhuma contencao ativa para reverter")

    _set(conn, contain.id, status="reverting")
    action_event(conn, contain.id, "reverting",
                 f"operador {operator}")
    res = conn.execute(actions.insert().values(
        incident_id=incident_id, approval_id=None, kind="revert",
        status="pending", attempts=0, reverts_action_id=contain.id,
        created_at=utcnow(), updated_at=utcnow()))
    rid = res.inserted_primary_key[0]
    action_event(conn, rid, "registered",
                 f"reverte acao {contain.id}; operador {operator}")
    if contain_id is not None:
        action_event(conn, rid, "expiry_registered", f"contencao {contain.id} expirada")
    audit(conn, operator, "revert_requested", "incident", incident_id,
          f"acao {contain.id}")

    return rid, contain


def revert(conn: Connection, incident_id: int, operator: str,
           connector: SimConnector) -> Outcome:
    """Execute a simulated reversal in the same transaction as its intent."""
    if isinstance(connector, NftConnector):
        raise TypeError("Native reversal requires a committed intent")
    rid, contain = register_revert(conn, incident_id, operator, connector)
    approval = conn.execute(
        select(approvals).where(approvals.c.id == contain.approval_id)
    ).first()
    _set(conn, rid, attempts=1)
    try:
        connector.remove(contain.connector_rule_id)
        rules = connector.query(approval.target_ip, approval.scope_segment)
        _set(conn, rid, observed_state=json.dumps(rules, default=str))
        if any(r["rule_id"] == contain.connector_rule_id for r in rules):
            _set(conn, contain.id, status=contain.status)
            _set(conn, rid, status="indeterminate")
            action_event(conn, rid, "indeterminate",
                         "regra ainda consta apos remocao")
            return Outcome(ok=False, action_id=rid, status="indeterminate")
        _set(conn, rid, status="reverted")
        _set(conn, contain.id, status="reverted")
        action_event(conn, rid, "reverted", "estado consultado sem a regra")
        action_event(conn, contain.id, "reverted", f"via acao {rid}")
        conn.execute(incidents.update()
                     .where(incidents.c.id == incident_id)
                     .values(status="open"))
        audit(conn, "noid", "incident_reopened", "incident", incident_id,
              "contencao revertida")
        return Outcome(ok=True, action_id=rid, status="reverted")
    except ConnectorTimeout as exc:
        # Regra pode ter sido removida: confere antes de declarar.
        rules = connector.query(approval.target_ip, approval.scope_segment)
        _set(conn, rid, observed_state=json.dumps(rules, default=str))
        if not any(r["rule_id"] == contain.connector_rule_id for r in rules):
            _set(conn, rid, status="reverted")
            _set(conn, contain.id, status="reverted")
            action_event(conn, rid, "reverted",
                         "timeout, mas consulta confirmou remocao")
            action_event(conn, contain.id, "reverted", f"via acao {rid}")
            conn.execute(incidents.update().where(incidents.c.id == incident_id)
                         .values(status="open"))
            audit(conn, "noid", "incident_reopened", "incident", incident_id,
                  "contencao revertida apos timeout")
            return Outcome(ok=True, action_id=rid, status="reverted")
        _set(conn, contain.id, status=contain.status)
        _set(conn, rid, status="indeterminate", last_error=str(exc))
        action_event(conn, rid, "indeterminate", str(exc))
        return Outcome(ok=False, action_id=rid, status="indeterminate",
                       detail=str(exc))
    except ConnectorError as exc:
        _set(conn, contain.id, status=contain.status)
        _set(conn, rid, status="failed", last_error=str(exc))
        action_event(conn, rid, "failed", str(exc))
        return Outcome(ok=False, action_id=rid, status="failed",
                       detail=str(exc))


def _native_revert_state(conn, reversal, contain, approval, connector):
    rules = connector.query(approval.target_ip, approval.scope_segment)
    _set(conn, reversal.id, observed_state=json.dumps(rules, default=str))
    if any(rule["rule_id"] == contain.connector_rule_id for rule in rules):
        return False

    _set(conn, reversal.id, status="reverted", last_error=None)
    _set(conn, contain.id, status="reverted")
    action_event(conn, reversal.id, "reverted", "estado consultado sem a regra")
    action_event(conn, contain.id, "reverted", f"via acao {reversal.id}")
    conn.execute(incidents.update().where(incidents.c.id == reversal.incident_id)
                 .values(status="open"))
    audit(conn, "noid", "incident_reopened", "incident", reversal.incident_id,
          "contencao revertida")
    return True


def resume_native_revert(engine: Engine, rid: int, connector: NftConnector) -> Outcome:
    with session(engine) as conn:
        reversal = conn.execute(select(actions).where(actions.c.id == rid)).one()
        if reversal.status == "reverted":
            return Outcome(ok=True, action_id=rid, status="reverted")
        contain = conn.execute(select(actions).where(
            actions.c.id == reversal.reverts_action_id)).one()
        approval = conn.execute(select(approvals).where(
            approvals.c.id == contain.approval_id)).one()
        try:
            if _native_revert_state(conn, reversal, contain, approval, connector):
                return Outcome(ok=True, action_id=rid, status="reverted")
        except ConnectorError as exc:
            status = "indeterminate" if reversal.attempts >= MAX_ATTEMPTS else "pending"
            _set(conn, rid, status=status, last_error=str(exc))
            return Outcome(ok=False, action_id=rid, status="indeterminate", detail=str(exc))

        if reversal.attempts >= MAX_ATTEMPTS:
            detail = "limite de tentativas de remocao atingido"
            if reversal.status != "indeterminate":
                _set(conn, rid, status="indeterminate", last_error=detail)
                action_event(conn, rid, "indeterminate", detail)
            return Outcome(ok=False, action_id=rid, status="indeterminate", detail=detail)
        attempt = reversal.attempts + 1
        _set(conn, rid, attempts=attempt)
        action_event(conn, rid, "remove_attempt", f"tentativa {attempt}/{MAX_ATTEMPTS}")

    # Both the intent and this attempt survive interruption during the delete.
    error = None
    try:
        connector.remove(contain.connector_rule_id)
    except ConnectorError as exc:
        error = str(exc)

    with session(engine) as conn:
        try:
            if _native_revert_state(conn, reversal, contain, approval, connector):
                return Outcome(ok=True, action_id=rid, status="reverted")
        except ConnectorError as exc:
            error = str(exc)
        detail = error or "regra ainda consta apos remocao"
        _set(conn, rid, status="indeterminate" if attempt >= MAX_ATTEMPTS else "pending",
             last_error=detail)
        action_event(conn, rid, "indeterminate", detail)
    return Outcome(ok=False, action_id=rid, status="indeterminate", detail=detail)


def reconcile_engine(engine: Engine, connector_factory, *, automatic=False) -> dict:
    with session(engine) as conn:
        connector = connector_factory(conn)
        report = reconcile(conn, connector)
        if not isinstance(connector, NftConnector):
            return report
        pending = conn.execute(open_native_reversals().order_by(actions.c.id)).all()
        expired_reversals = set(conn.scalars(select(action_events.c.action_id).where(
            action_events.c.event == "expiry_registered",
            action_events.c.action_id.in_([reversal.id for reversal in pending]),
        )))
        for reversal in pending:
            if reversal.id not in report["still_pending"]:
                report["still_pending"].append(reversal.id)

    for reversal in pending:
        if (automatic and reversal.attempts
                and reversal.updated_at + REVERT_RETRY_DELAY > utcnow()):
            continue
        outcome = resume_native_revert(engine, reversal.id, connector)
        if outcome.ok:
            report["still_pending"].remove(reversal.id)
            if reversal.id in expired_reversals:
                report["expired_reverted"] += 1
    if automatic and containment_paused() and not (pending or report["verified"]):
        # Polling unwritten actions during a pause should not flood the audit log.
        return report
    with session(engine) as conn:
        audit(conn, "noid", "reconcile", "system", "-", json.dumps(report))
    return report


def reconcile(conn: Connection, connector: SimConnector | NftConnector) -> dict:
    """Retoma pendencias apos reinicio e vence contencoes expiradas.

    Uma expiracao so aparece como concluida apos a reversao confirmada.
    """
    report = {"retried": 0, "verified": 0, "expired_reverted": 0,
              "still_pending": []}
    now = utcnow()
    paused = containment_paused()

    for act in conn.execute(
            select(actions).where(actions.c.status == "pending")).all():
        if act.kind == "contain":
            if paused:
                if isinstance(connector, NftConnector):
                    approval = conn.execute(select(approvals).where(
                        approvals.c.id == act.approval_id,
                    )).one()
                    # A native write may have survived a rollback. Observe it
                    # even after expiry so the reversal below can remove it.
                    try:
                        if _query_settles(conn, connector, act, approval):
                            continue
                    except ConnectorError:
                        pass
                report["still_pending"].append(act.id)
                continue
            out = execute_contain(conn, act.id, connector)
            report["retried"] += 1
            if out.status not in ("verified", "applied"):
                report["still_pending"].append(act.id)
        elif act.kind == "revert":
            contain = conn.execute(
                select(actions).where(
                    actions.c.id == act.reverts_action_id)).first()
            report["still_pending"].append(act.id) if contain else None

    for act in conn.execute(
            select(actions).where(actions.c.status == "applied")).all():
        if act.kind == "contain" and verify(conn, act.id, connector):
            report["verified"] += 1

    expired = conn.execute(
        select(actions).where(
            actions.c.kind == "contain",
            actions.c.status.in_(["applied", "verified"]),
            actions.c.expires_at < now)).all()
    for act in expired:
        if isinstance(connector, NftConnector):
            rid, _ = register_revert(conn, act.incident_id, "noid:expiry", connector,
                                     contain_id=act.id)
            if rid not in report["still_pending"]:
                report["still_pending"].append(rid)
            continue
        out = revert(conn, act.incident_id, "noid:expiry", connector)
        if out.ok:
            report["expired_reverted"] += 1
        else:
            report["still_pending"].append(act.id)
    if not isinstance(connector, NftConnector):
        audit(conn, "noid", "reconcile", "system", "-", json.dumps(report))
    return report
