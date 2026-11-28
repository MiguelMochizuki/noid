"""Operator inbox and acknowledgements of specific action results."""
import os
from importlib.resources import files

from fastapi import HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import String, cast, func, literal, select
from sqlalchemy.exc import IntegrityError

from .problem_types import LABELS, ProblemType, classify
from .db import action_reviews, actions, approvals, audit, audit_log, incidents, session


class Review(BaseModel):
    action_id: int = Field(gt=0)
    operator: str = Field(default="operador-local", min_length=1, max_length=80)


def register_operations(app, engine, lock, simulated, policy, access):
    @app.get("/operacao", response_class=HTMLResponse)
    def dashboard():
        return files("noid").joinpath("operations.html").read_text(encoding="utf8")

    # FastAPI não valida o default contra ge/le: limita aqui.
    default_limit = min(max(int(os.getenv("NOID_OPERATIONS_LIMIT") or 500), 1), 2000)

    @app.get("/api/operations")
    def inbox(limit: int = Query(default=default_limit, ge=1, le=2000)):
        latest = select(actions.c.incident_id, func.max(actions.c.id).label("id")).group_by(
            actions.c.incident_id
        ).subquery()
        # Uma reversão não tem aprovação própria: o responsável é quem a pediu,
        # registrado em `revert_requested` (operador ou `noid:expiry`). Sem esse
        # registro, cai para quem aprovou a contenção revertida.
        requester = select(audit_log.c.actor).where(
            audit_log.c.event == "revert_requested", audit_log.c.entity == "incident",
            audit_log.c.entity_id == cast(incidents.c.id, String),
            audit_log.c.detail == literal("acao ") + cast(actions.c.reverts_action_id, String),
        ).order_by(audit_log.c.id.desc()).limit(1).correlate(incidents, actions).scalar_subquery()
        reverted = actions.alias("reverted")
        reverted_approval = approvals.alias("reverted_approval")
        actor = func.coalesce(approvals.c.operator, requester, reverted_approval.c.operator)
        query = select(incidents, actions.c.id.label("action_id"),
                       actions.c.status.label("action_status"), actor.label("action_actor"),
                       action_reviews.c.operator).outerjoin(
            latest, latest.c.incident_id == incidents.c.id
        ).outerjoin(actions, actions.c.id == latest.c.id).outerjoin(
            approvals, approvals.c.id == actions.c.approval_id
        ).outerjoin(
            reverted, reverted.c.id == actions.c.reverts_action_id
        ).outerjoin(
            reverted_approval, reverted_approval.c.id == reverted.c.approval_id
        ).outerjoin(
            action_reviews, action_reviews.c.action_id == actions.c.id
        ).order_by(incidents.c.id.desc()).limit(limit)
        with lock, engine.connect() as conn:
            rows = [dict(row) for row in conn.execute(query).mappings()]
        for row in rows:
            row["problem_type"] = classify(row["signature_id"], row["signature"])
        return {"problem_types": [{"id": kind, "label": LABELS[kind]} for kind in ProblemType],
                "incidents": rows, "simulated": simulated,
                "demo": bool(simulated and access is None and policy and
                             policy.device == "cam-01" and policy.signature == "Noid lab: destino sinalizado")}

    @app.post("/api/incidents/{incident_id}/review")
    def review(incident_id: int, payload: Review, request: Request):
        actor = getattr(request.state, "actor", payload.operator)
        with lock, session(engine) as conn:
            row = conn.execute(select(actions).where(actions.c.incident_id == incident_id)
                               .order_by(actions.c.id.desc()).limit(1).with_for_update()).first()
            if not row or row.id != payload.action_id or row.status not in ("verified", "reverted"):
                raise HTTPException(409, "O resultado mudou ou ainda não foi confirmado.")
            def recorded():
                return conn.execute(select(action_reviews).where(
                    action_reviews.c.action_id == row.id)).mappings().first()
            previous = recorded()
            if previous:
                return dict(previous)
            try:
                with conn.begin_nested():
                    conn.execute(action_reviews.insert().values(action_id=row.id, operator=actor))
            except IntegrityError:
                previous = recorded()
                if not previous:
                    raise
                return dict(previous)
            audit(conn, actor, "result_reviewed", "action", row.id, f"incident={incident_id}")
            return dict(recorded())
