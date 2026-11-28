"""Painel minimo do operador + API JSON.

Aviso permanente na UI: o conector e SIMULADO — o estado exibido e mantido
pelo proprio Noid e nao reflete trafego real.
"""

from __future__ import annotations

import asyncio
import html
import json
from contextlib import asynccontextmanager
from hashlib import sha256
from dataclasses import asdict
from datetime import datetime
from ipaddress import ip_address
from secrets import token_urlsafe
from threading import Event, Lock, Thread
from time import monotonic
from typing import Literal

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError

from . import actions as act
from .dossier import render_dossier, render_dossier_fragment
from .demo_scenarios import register_demo_scenarios, render_demo_scenarios
from .readiness import render_readiness
from .access import Access
from .agent import agent_enabled, register_agent_routes, run_agent
from .connector import ConnectorError, SimConnector, connector_factory, get_knobs
from .correlate import attach_observation, correlate_pending
from .db import (
    action_events,
    action_reviews,
    actions,
    approvals,
    assets,
    bindings,
    deployment,
    connector_deployment,
    event_jobs,
    audit,
    audit_log,
    flows,
    incident_evidence,
    incidents,
    observations,
    session,
)
from .detect import detect_flows, emit_alerts
from .flowio import FLOW_SOURCE as FLOW_FEED_SOURCE, load_flows, parse_flow
from .ingest import _event_key, eve_already_ingested, insert_eve_alert
from .operations import register_operations
from .remediation import LabRemediationPolicy
from .slack import SlackNotifier, run_slack_sender
from .dhcp_api import register_dhcp_routes
from .operator_app import register_operator_app
from .post_incident_demo import register_demo
from .triage import triage_incident
from .worker import run_worker

SIM_BANNER = (
    "CONECTOR SIMULADO — o estado abaixo e mantido pelo proprio Noid. "
    "Nao reflete trafego real; comprovacao de efeito fica para o "
    "laboratorio isolado."
)

STATUS_LABEL = {
    "open": "aberto", "contained": "contido", "resolved": "resolvido",
    "pending": "pendente", "applied": "aplicada", "verified": "verificada",
    "reverting": "em reversao", "reverted": "revertida",
    "indeterminate": "indeterminada", "blocked": "bloqueada",
    "failed": "falhou",
}
TRIAGE_LABEL = {
    "pending": "pendente", "ok": "modelo respondeu",
    "model_unavailable": "modelo indisponivel (triagem por regras)",
    "rules_only": "somente regras", "failed": "resposta invalida do modelo",
}


class AlertDetails(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    signature: str = Field(min_length=1, max_length=255, pattern=r"\S")
    signature_id: int | str | None = None
    severity: int | None = Field(default=None, ge=1, le=2_147_483_647)

    @field_validator("signature_id")
    @classmethod
    def limit_signature_id(cls, value: int | str | None) -> int | str | None:
        if value is not None and len(str(value)) > 40:
            raise ValueError("signature_id deve ter no maximo 40 caracteres")
        return value


class SuricataAlert(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    event_type: Literal["alert"]
    timestamp: str
    site: str = Field(default="lab", min_length=1, max_length=60, pattern=r"\S")
    segment: str = Field(min_length=1, max_length=60, pattern=r"\S")
    src_ip: str = Field(max_length=45)
    dest_ip: str | None = Field(default=None, max_length=45)
    dest_port: int | None = Field(default=None, ge=0, le=65535)
    proto: str | None = Field(default=None, max_length=10)
    flow_id: int | None = Field(default=None, ge=0, le=18_446_744_073_709_551_615)
    alert: AlertDetails

    @field_validator("timestamp")
    @classmethod
    def require_timezone(cls, value: str) -> str:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None:
            raise ValueError("timestamp deve incluir fuso horario")
        return value

    @field_validator("src_ip", "dest_ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value is not None:
            ip_address(value)
        return value


class RevertRequest(BaseModel):
    operator: str | None = Field(default=None, min_length=1, max_length=80, pattern=r"\S")


class ApproveRequest(BaseModel):
    operator: str | None = Field(default=None, min_length=1, max_length=80, pattern=r"\S")
    ttl_seconds: int = Field(default=1800, ge=1, le=86400)
    idempotency_key: str | None = Field(default=None, max_length=120)


class ResolveRequest(BaseModel):
    operator: str | None = Field(default=None, min_length=1, max_length=80, pattern=r"\S")
    note: str | None = Field(default=None, max_length=500)


class FlowBatch(BaseModel):
    flows: list[dict] = Field(min_length=1, max_length=1000)


PANEL_SESSION_COOKIE = "noid_panel_session"
PANEL_SESSION_SECONDS = 30 * 60
PANEL_SESSION_LIMIT = 256


def panel_login_page(status_code: int = 200, error: str = "") -> HTMLResponse:
    message = f"<p role='alert'>{esc(error)}</p>" if error else ""
    return HTMLResponse(
        "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>Acesso ao Noid</title><style>{CSS}</style></head><body>"
        "<header><h1>Acesso ao Noid</h1></header>"
        f"<main><section class='card'>{message}"
        "<form method='post' action='/panel/login'>"
        "<label for='token'>Credencial de operador</label> "
        "<input id='token' name='token' type='password' required autocomplete='off'> "
        "<button type='submit'>Entrar</button></form></section></main></body></html>",
        status_code=status_code,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "same-origin"},
    )


def panel_same_origin(request: Request) -> bool:
    return request.headers.get("origin") == f"{request.url.scheme}://{request.url.netloc}"


def panel_transport_allowed(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    if request.url.scheme != "http" or request.client is None:
        return False
    try:
        peer_is_loopback = ip_address(request.client.host).is_loopback
    except ValueError:
        return False
    return peer_is_loopback and request.url.hostname in {"localhost", "127.0.0.1", "::1"}


def panel_cookie_route(path: str) -> bool:
    return path in {"/", "/panel/logout", "/readiness"} or path.startswith(
        ("/incidents/", "/demo/"),
    )


def create_app(engine: Engine) -> FastAPI:
    paused = act.containment_paused()
    access = Access.from_env()
    panel_sessions: dict[str, tuple[str, float]] = {}
    mode, connector = connector_factory(authenticated=access is not None)
    simulated = mode == "sim"
    notice = SIM_BANNER if simulated else "nftables: estado do filtro Linux neste namespace."
    ingress_lock = Lock()
    slack_notifier = SlackNotifier.from_env()
    if slack_notifier is not None and access is None:
        raise ValueError("Slack notifications require authenticated ingestion")
    auto_remediation = LabRemediationPolicy.from_env(access.site if access else "lab")
    connector_identity = mode
    if not simulated:
        native = connector(None)
        connector_identity = f"{mode}:{native.segment}:{native.port}"
    with session(engine) as conn:
        if paused:
            audit(conn, "noid", "containment_paused", "system", "-", "NOID_PAUSE_CONTAINMENT=1")
        stored_mode = conn.scalar(select(connector_deployment.c.mode).where(
            connector_deployment.c.id == 1,
        ))
        if stored_mode is not None and stored_mode != connector_identity:
            raise ValueError("Database is bound to another connector")
        if not simulated and stored_mode is None:
            if conn.scalar(select(actions.c.id).limit(1)) is not None:
                raise ValueError("Use a fresh database for nftables")
            if native.all_state():
                raise ValueError("A new native deployment requires an empty nftables set")
            conn.execute(connector_deployment.insert().values(
                id=1, mode=connector_identity,
            ))
        site = conn.scalar(select(deployment.c.site).where(deployment.c.id == 1))
        if site is not None and (access is None or site != access.site):
            raise ValueError("Database is bound to a secured Noid site")
        if site is None and access is not None:
            if access.site != "lab" and conn.scalar(select(assets.c.id).limit(1)) is not None:
                raise ValueError("Use a fresh database for the new site")
            conn.execute(deployment.insert().values(id=1, site=access.site))

    @asynccontextmanager
    async def lifespan(_app):
        stop = Event()
        thread = None
        if access is not None:
            thread = Thread(target=run_worker, daemon=True,
                            args=(engine, ingress_lock, auto_remediation, stop, connector,
                                  slack_notifier))
            thread.start()
        agent_thread = None
        if agent_enabled():
            agent_thread = Thread(target=run_agent, daemon=True,
                                  args=(engine, ingress_lock, connector, stop))
            agent_thread.start()
        slack_thread = None
        if slack_notifier is not None:
            slack_thread = Thread(target=run_slack_sender, daemon=True,
                                  args=(engine, slack_notifier, stop))
            slack_thread.start()
        try:
            yield
        finally:
            stop.set()
            if thread is not None:
                await asyncio.to_thread(thread.join, 5)
            if slack_thread is not None:
                await asyncio.to_thread(slack_thread.join, 5)
            if agent_thread is not None:
                await asyncio.to_thread(agent_thread.join, 5)

    app = FastAPI(title="Noid — painel de laboratorio", lifespan=lifespan)
    register_dhcp_routes(app, engine, ingress_lock)
    register_agent_routes(app, engine, ingress_lock)
    demo_enabled = register_demo(app)
    register_operator_app(app)
    if simulated:
        register_demo_scenarios(app)

    @app.middleware("http")
    async def authorize(request: Request, call_next):
        if access is not None:
            path = request.url.path
            if (request.method, path) in (("GET", "/api/health"), ("GET", "/operacao"),
                                          ("GET", "/app")) or (
                request.method == "GET" and path.startswith("/app/assets/")
            ):
                # A interface é pública; os dados continuam exigindo token de operador.
                return await call_next(request)
            if request.url.path.startswith(("/mcp/", "/agent-tools")):
                # Ferramentas do agente: o token da execução é a credencial.
                return await call_next(request)
            if (request.method, request.url.path) == ("POST", "/panel/login"):
                return await call_next(request)
            path = request.url.path
            session_id = request.cookies.get(PANEL_SESSION_COOKIE, "")
            if "authorization" not in request.headers and panel_cookie_route(path):
                identity = panel_sessions.get(session_id)
                if (identity is not None and identity[1] > monotonic()
                        and panel_transport_allowed(request)):
                    if request.method not in ("GET", "HEAD") and not panel_same_origin(request):
                        return JSONResponse({"detail": "Same-origin request required"}, status_code=403)
                    request.state.actor = identity[0]
                    request.state.panel_session = session_id
                    response = await call_next(request)
                    response.headers["Cache-Control"] = "no-store"
                    return response
                panel_sessions.pop(session_id, None)
                if (request.method, path) == ("GET", "/"):
                    if not panel_transport_allowed(request):
                        return HTMLResponse(
                            "<p>Use HTTPS para acessar o painel fora do laboratório local.</p>",
                            status_code=403, headers={"Cache-Control": "no-store"},
                        )
                    return panel_login_page()
            role = {
                ("POST", "/api/events/suricata"): "suricata",
                ("POST", "/api/device-observations/dhcp"): "dhcp",
            }.get((request.method, request.url.path))
            if role is None and (request.method, request.url.path) == \
                    ("POST", "/api/flows"):
                # sensor de fluxo dedicado quando configurado; senao,
                # a credencial de suricata tambem alimenta o feed.
                role = "flows" if "flows" in access.roles else "suricata"
            role = role or "operator"
            try:
                request.state.actor = access.require(request, role)
            except HTTPException as exc:
                return JSONResponse({"detail": exc.detail}, status_code=exc.status_code,
                                    headers=exc.headers)
        return await call_next(request)

    if access is not None:
        @app.post("/panel/login", response_class=HTMLResponse)
        async def panel_login(request: Request, token: str = Form(..., max_length=4096)):
            if not panel_transport_allowed(request):
                return panel_login_page(403, "Use HTTPS para acessar o painel fora do laboratório local.")
            if not panel_same_origin(request):
                return panel_login_page(403, "Origem inválida.")
            if not token.isascii() or any(char.isspace() for char in token):
                return panel_login_page(401, "Credencial inválida.")
            credential_request = Request({
                **request.scope,
                "headers": [(b"authorization", b"Bearer " + token.encode("ascii"))],
            })
            try:
                actor = access.require(credential_request, "operator")
            except HTTPException as exc:
                return panel_login_page(exc.status_code, "Credencial de operador inválida.")
            now = monotonic()
            for key, (_, expires) in tuple(panel_sessions.items()):
                if expires <= now:
                    del panel_sessions[key]
            if len(panel_sessions) >= PANEL_SESSION_LIMIT:
                del panel_sessions[next(iter(panel_sessions))]
            previous_session = request.cookies.get(PANEL_SESSION_COOKIE, "")
            panel_sessions.pop(previous_session, None)
            session_id = token_urlsafe(32)
            panel_sessions[session_id] = (actor, now + PANEL_SESSION_SECONDS)
            response = RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"})
            response.set_cookie(
                PANEL_SESSION_COOKIE, session_id, max_age=PANEL_SESSION_SECONDS,
                httponly=True, samesite="strict", secure=request.url.scheme == "https",
            )
            return response

        @app.post("/panel/logout")
        async def panel_logout(request: Request):
            if not panel_same_origin(request):
                return JSONResponse({"detail": "Same-origin request required"}, status_code=403)
            panel_sessions.pop(request.cookies.get(PANEL_SESSION_COOKIE, ""), None)
            response = RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"})
            response.delete_cookie(
                PANEL_SESSION_COOKIE, httponly=True, samesite="strict",
                secure=request.url.scheme == "https",
            )
            return response

    @app.get("/", response_class=HTMLResponse)
    def panel(request: Request):
        with ingress_lock, engine.connect() as conn:
            return render_panel(
                conn, request, connector(conn), notice,
                demo_enabled=demo_enabled, paused=paused,
            )

    register_operations(app, engine, ingress_lock, simulated, auto_remediation, access)

    @app.get("/api/devices")
    def list_devices():
        with ingress_lock, engine.connect() as conn:
            rows = conn.execute(select(assets).order_by(assets.c.id)).mappings()
            return [dict(row) for row in rows]

    @app.get("/api/health")
    def health():
        return {"status": "ok", "connector": mode, "simulated": simulated}

    @app.get("/api/events")
    def list_events(limit: int = Query(default=100, ge=1, le=1000),
                    incident_id: int | None = None,
                    segment: str | None = None):
        stmt = (
            select(
                observations,
                event_jobs.c.observation_id.label("job_observation_id"),
                event_jobs.c.incident_id,
                event_jobs.c.completed_at,
                event_jobs.c.failed,
            )
            .select_from(observations.outerjoin(
                event_jobs,
                event_jobs.c.observation_id == observations.c.id,
            ))
            .order_by(observations.c.observed_at.desc(), observations.c.id.desc())
            .limit(limit)
        )
        conds = []
        if incident_id is not None:
            conds.append(event_jobs.c.incident_id == incident_id)
        if segment is not None:
            conds.append(observations.c.segment == segment)
        if conds:
            stmt = stmt.where(and_(*conds))
        with ingress_lock, engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        out = []
        for row in rows:
            item = dict(row)
            has_job = item.pop("job_observation_id") is not None
            completed_at = item.pop("completed_at")
            failed = item.pop("failed")
            if has_job:
                item["job_status"] = (
                    "failed" if failed
                    else "processed" if completed_at is not None
                    else "pending"
                )
            else:
                item["job_status"] = None
            out.append(item)
        return out

    @app.post(
        "/api/events/suricata", status_code=201,
        responses={200: {"description": "Alerta ja ingerido"}},
    )
    def ingest_suricata(alert: SuricataAlert, request: Request):
        eve = alert.model_dump(exclude_unset=True)
        if access is not None:
            if "site" in eve and eve["site"] != access.site:
                raise HTTPException(403, "Alert site does not match credential")
            eve["site"] = access.site
            source = "eve:" + sha256(request.state.actor.encode()).hexdigest()[:36]
            with ingress_lock, session(engine) as conn:
                existing = conn.execute(
                    select(event_jobs).join(observations).where(
                        observations.c.source == source,
                        observations.c.source_event_id == _event_key(eve, exact=True),
                    )
                ).first()
                if existing is not None:
                    return JSONResponse({
                        "status": "duplicate", "event_id": existing.observation_id,
                    }, status_code=200)
                event_id = insert_eve_alert(conn, eve, exact=True, source=source)
                conn.execute(event_jobs.insert().values(observation_id=event_id))
            return {"status": "ingested", "event_id": event_id}
        with ingress_lock:
            try:
                with session(engine) as conn:
                    if eve_already_ingested(conn, eve):
                        return JSONResponse({"status": "duplicate"}, status_code=200)
                    observation_id = insert_eve_alert(conn, eve, exact=True)
                    observation = conn.execute(select(observations).where(
                        observations.c.id == observation_id,
                    )).one()
                    incident_id = attach_observation(conn, observation)
                    result = {"status": "ingested", "incident_id": incident_id}
                    if auto_remediation is not None:
                        result["remediation"] = auto_remediation.evaluate(
                            conn, incident_id, observation,
                        )
            except IntegrityError:
                with engine.connect() as conn:
                    if not eve_already_ingested(conn, eve):
                        raise
                return JSONResponse({"status": "duplicate"}, status_code=200)
        return result

    @app.post("/api/flows", status_code=201)
    def ingest_flows(batch: FlowBatch, request: Request):
        """Feed de fluxos do sensor de trafego: armazena, detecta e
        enfileira os alertas para o worker (ou correlaciona inline sem
        auth, como no ingest de EVE)."""
        records = [r for r in (parse_flow(d) for d in batch.flows)
                   if r is not None]
        actor = getattr(request.state, "actor", None)
        source = (FLOW_FEED_SOURCE if actor is None else
                  "flow:" + sha256(actor.encode()).hexdigest()[:35])
        with ingress_lock, session(engine) as conn:
            stats = load_flows(conn, records, source=source,
                               site=access.site if access else "lab")
            alerts = detect_flows(conn)
            emit = emit_alerts(conn, alerts, enqueue=access is not None)
            correlated = 0 if access is not None else correlate_pending(conn)
        return {"flows": stats, "alerts": emit,
                "correlated": correlated}

    @app.get("/api/flows")
    def list_flows(limit: int = Query(default=100, ge=1, le=1000),
                   segment: str | None = None, src_ip: str | None = None,
                   dst_ip: str | None = None, proto: str | None = None):
        stmt = (
            select(flows)
            .order_by(flows.c.observed_at.desc(), flows.c.id.desc())
            .limit(limit)
        )
        conds = []
        if segment is not None:
            conds.append(flows.c.segment == segment)
        if src_ip is not None:
            conds.append(flows.c.src_ip == src_ip)
        if dst_ip is not None:
            conds.append(flows.c.dst_ip == dst_ip)
        if proto is not None:
            conds.append(flows.c.proto == proto)
        if conds:
            stmt = stmt.where(and_(*conds))
        with ingress_lock, engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [dict(row) for row in rows]

    @app.get("/api/events/{event_id}")
    def event_status(event_id: int):
        with ingress_lock, engine.connect() as conn:
            job = conn.execute(select(event_jobs).where(
                event_jobs.c.observation_id == event_id,
            )).first()
        if job is None:
            raise HTTPException(404, "Event not found")
        return {"event_id": event_id, "incident_id": job.incident_id,
                "status": "failed" if job.failed else ("processed" if job.completed_at else "pending")}

    @app.get("/api/incidents")
    def list_incidents(status: str | None = None,
                       priority: str | None = None,
                       needs_review: bool | None = None,
                       asset_id: int | None = None,
                       limit: int = Query(default=200, ge=1, le=1000),
                       offset: int = Query(default=0, ge=0)):
        stmt = (
            select(incidents)
            .order_by(incidents.c.id.desc())
            .limit(limit)
            .offset(offset)
        )
        conds = []
        if status is not None:
            conds.append(incidents.c.status == status)
        if priority is not None:
            conds.append(incidents.c.priority == priority)
        if needs_review is not None:
            conds.append(incidents.c.needs_review == needs_review)
        if asset_id is not None:
            conds.append(incidents.c.asset_id == asset_id)
        if conds:
            stmt = stmt.where(and_(*conds))
        with ingress_lock, engine.connect() as conn:
            rows = conn.execute(stmt).all()
            return [dict(r._mapping) for r in rows]

    @app.get("/api/incidents/{incident_id}")
    def incident_detail(incident_id: int):
        with ingress_lock, engine.connect() as conn:
            return detail_payload(conn, incident_id)

    @app.get("/api/incidents/{incident_id}/timeline")
    def incident_timeline(incident_id: int):
        with ingress_lock, engine.connect() as conn:
            if conn.execute(
                    select(incidents.c.id).where(
                        incidents.c.id == incident_id)).scalar_one_or_none() \
                    is None:
                raise HTTPException(404, "incident not found")
            action_ids = [row[0] for row in conn.execute(
                select(actions.c.id).where(
                    actions.c.incident_id == incident_id)).all()]
            approval_ids = [row[0] for row in conn.execute(
                select(actions.c.approval_id).where(
                    actions.c.incident_id == incident_id,
                    actions.c.approval_id.is_not(None))).all()]
            items = []
            for ev in conn.execute(
                    select(action_events)
                    .join(actions, action_events.c.action_id == actions.c.id)
                    .where(actions.c.incident_id == incident_id)):
                items.append({
                    "at": ev.at, "source": "action_event",
                    "action_id": ev.action_id, "event": ev.event,
                    "detail": ev.detail,
                })
            audit_conds = [
                and_(audit_log.c.entity == "incident",
                     audit_log.c.entity_id == str(incident_id)),
            ]
            if action_ids:
                audit_conds.append(and_(
                    audit_log.c.entity == "action",
                    audit_log.c.entity_id.in_([str(i) for i in action_ids])))
            if approval_ids:
                audit_conds.append(and_(
                    audit_log.c.entity == "approval",
                    audit_log.c.entity_id.in_(
                        [str(i) for i in approval_ids])))
            for entry in conn.execute(
                    select(audit_log).where(or_(*audit_conds))):
                items.append({
                    "at": entry.at, "source": "audit",
                    "actor": entry.actor, "event": entry.event,
                    "entity": entry.entity, "entity_id": entry.entity_id,
                    "detail": entry.detail,
                })
        items.sort(key=lambda item: item["at"])
        return items[:1000]

    @app.post("/api/incidents/{incident_id}/approve")
    def approve_incident(incident_id: int, request: Request,
                         payload: ApproveRequest | None = None):
        if not simulated:
            raise HTTPException(
                409, "Native containment requires the configured policy")
        payload = payload or ApproveRequest()
        actor = getattr(request.state, "actor", None) or payload.operator
        if actor is None:
            raise HTTPException(422, "Operator required")
        refusal = None
        with ingress_lock, session(engine) as conn:
            if conn.execute(
                    select(incidents.c.id).where(
                        incidents.c.id == incident_id)).scalar_one_or_none() \
                    is None:
                raise HTTPException(404, "incident not found")
            try:
                approval_id = act.approve(
                    conn, incident_id, actor, payload.ttl_seconds,
                    idempotency_key=payload.idempotency_key
                    or f"api-{incident_id}-{actor}")
            except act.PolicyError as exc:
                refusal = str(exc)
                audit(conn, actor, "approval_refused", "incident",
                      incident_id, refusal)
            else:
                action_id = conn.execute(
                    select(actions.c.id).where(
                        actions.c.approval_id == approval_id)).scalar_one()
                outcome = act.execute_contain(conn, action_id, connector(conn))
        if refusal is not None:
            raise HTTPException(409, refusal)
        return {"approval_id": approval_id, "ok": outcome.ok,
                "action_id": outcome.action_id, "status": outcome.status,
                "detail": outcome.detail}

    @app.post("/api/incidents/{incident_id}/triage")
    def triage_incident_endpoint(incident_id: int):
        with ingress_lock, session(engine) as conn:
            try:
                result = triage_incident(conn, incident_id)
            except KeyError:
                raise HTTPException(404, "incident not found") from None
        return {"incident_id": incident_id, "status": result.status,
                "error": result.error,
                "output": result.output.model_dump() if result.output else None}

    @app.post("/api/incidents/{incident_id}/resolve")
    def resolve_incident(incident_id: int, request: Request,
                         payload: ResolveRequest | None = None):
        payload = payload or ResolveRequest()
        actor = getattr(request.state, "actor", None) or payload.operator
        if actor is None:
            raise HTTPException(422, "Operator required")
        with ingress_lock, session(engine) as conn:
            inc = conn.execute(
                select(incidents).where(
                    incidents.c.id == incident_id)).first()
            if inc is None:
                raise HTTPException(404, "incident not found")
            if inc.status == "resolved":
                return {"incident_id": incident_id, "status": "resolved"}
            active = conn.execute(
                select(actions.c.id).where(
                    actions.c.incident_id == incident_id,
                    actions.c.kind == "contain",
                    actions.c.status.in_(
                        ("pending", "applied", "verified", "reverting",
                         "indeterminate")))).first()
            if inc.status == "contained" or active is not None:
                raise HTTPException(
                    409, "Reverta a contencao antes de resolver")
            conn.execute(incidents.update().where(
                incidents.c.id == incident_id).values(status="resolved"))
            audit(conn, actor, "incident_resolved", "incident", incident_id,
                  payload.note or "sem nota")
        return {"incident_id": incident_id, "status": "resolved"}

    @app.get("/api/incidents/{incident_id}/investigation")
    def incident_investigation(incident_id: int):
        from .investigate import investigate
        with ingress_lock, engine.connect() as conn:
            if conn.execute(select(incidents.c.id).where(
                    incidents.c.id == incident_id)).scalar_one_or_none() \
                    is None:
                raise HTTPException(404, "incident not found")
            inv = investigate(conn, incident_id)
        return {"incident_id": inv.incident_id,
                "recommendation": inv.recommendation,
                "justification": inv.justification,
                "findings": inv.findings,
                "evidence_refs": inv.evidence_refs,
                "facts": inv.facts}

    @app.get("/incidents/{incident_id}/dossier", response_class=HTMLResponse)
    def incident_dossier(incident_id: int, download: bool = False):
        if not simulated:
            raise HTTPException(404, "Dossiê disponível no simulador")
        with ingress_lock, engine.connect() as conn:
            payload = detail_payload(conn, incident_id)
            if "error" in payload:
                raise HTTPException(404, "Incidente inexistente")
            if not dossier_ready(payload["actions"]):
                raise HTTPException(409, "Aguardando confirmação da reversão")
            report = render_dossier(conn, payload)
        disposition = "attachment" if download else "inline"
        return HTMLResponse(report, headers={
            "Content-Disposition": f'{disposition}; filename="noid-incidente-{incident_id}.html"',
            "Cache-Control": "no-store",
        })

    @app.get("/readiness", response_class=HTMLResponse)
    def readiness_form():
        if not simulated:
            raise HTTPException(404, "Relatório disponível no simulador")
        latest_action = (
            select(func.max(actions.c.id))
            .where(
                actions.c.incident_id == incidents.c.id,
                ~and_(actions.c.kind == "contain", actions.c.status == "failed"),
            )
            .correlate(incidents)
            .scalar_subquery()
        )
        with ingress_lock, engine.connect() as conn:
            samples = conn.execute(
                select(incidents.c.id, incidents.c.signature)
                .join(actions, actions.c.id == latest_action)
                .where(actions.c.kind == "revert", actions.c.status == "reverted")
                .order_by(actions.c.id.desc())
            ).all()
        options = "".join(
            f"<option value='{row.id}'>Incidente #{row.id} · {esc(row.signature)}</option>"
            for row in samples
        )
        return (
            "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>Noid · Prontidão em segurança</title><style>{CSS}"
            "label { display: block; margin: 12px 0; }"
            "label input, label textarea, label select { display: block; max-width: 100%; }"
            "a { color: #a5d6ff; }</style></head><body>"
            "<header><a href='/'>Voltar ao painel</a></header>"
            "<main><section class='card'><h1>Relatório de prontidão em segurança</h1>"
            "<p>Autoavaliação para a demo. A evidência de laboratório é opcional.</p>"
            "<form method='post' action='/readiness'>"
            "<label>Nome do projeto <input name='project' required maxlength='120'></label>"
            "<label>Escopo declarado (opcional)"
            "<textarea name='scope' maxlength='1000' rows='3' cols='48'></textarea></label>"
            "<label>Evidência do simulador<select name='incident_id'>"
            f"{options}<option value=''>Sem exemplo de laboratório</option></select></label>"
            "<button type='submit'>Gerar e baixar HTML</button>"
            "</form></section></main></body></html>"
        )

    @app.post("/readiness", response_class=HTMLResponse)
    def download_readiness(
        project: str = Form(..., min_length=1, max_length=120, pattern=r"\S"),
        scope: str = Form("", max_length=1000),
        incident_id: int | None = Form(None),
    ):
        if not simulated:
            raise HTTPException(404, "Relatório disponível no simulador")
        evidence = None
        if incident_id is not None:
            with ingress_lock, engine.connect() as conn:
                payload = detail_payload(conn, incident_id)
                if "error" in payload:
                    raise HTTPException(404, "Incidente inexistente")
                if not dossier_ready(payload["actions"]):
                    raise HTTPException(409, "Aguardando confirmação da reversão")
                evidence = render_dossier_fragment(conn, payload, embedded=True)
        return HTMLResponse(render_readiness(project.strip(), scope.strip(), evidence), headers={
            "Content-Disposition": 'attachment; filename="noid-prontidao.html"',
            "Cache-Control": "no-store",
        })

    @app.post("/incidents/{incident_id}/approve")
    def approve_form(incident_id: int, request: Request, operator: str | None = Form(None),
                     ttl_seconds: int = Form(1800)):
        if not simulated:
            raise HTTPException(409, "Native containment requires the configured policy")
        actor = getattr(request.state, "actor", operator)
        if actor is None:
            raise HTTPException(422, "Operator required")
        with ingress_lock, session(engine) as conn:
            try:
                approval_id = act.approve(
                    conn, incident_id, actor, ttl_seconds,
                    idempotency_key=f"ui-{incident_id}-{actor}")
                action_id = conn.execute(
                    select(actions.c.id).where(
                        actions.c.approval_id == approval_id)).scalar_one()
                act.execute_contain(conn, action_id, connector(conn))
            except act.PolicyError as exc:
                audit(conn, actor, "approval_refused",
                      "incident", incident_id, str(exc))
        return RedirectResponse("/", status_code=303)

    def request_reversal(incident_id: int, actor: str, *, check_exists=True):
        # Keep the same lock across the commit and subsequent firewall operation.
        with ingress_lock:
            with session(engine) as conn:
                if check_exists and conn.scalar(select(incidents.c.id).where(
                    incidents.c.id == incident_id,
                )) is None:
                    raise HTTPException(status_code=404, detail="incidente inexistente")
                current = connector(conn)
                if simulated:
                    return act.revert(conn, incident_id, actor, current)
                rid, _ = act.register_revert(conn, incident_id, actor, current)
            return act.resume_native_revert(engine, rid, current)

    @app.post("/api/incidents/{incident_id}/revert")
    def revert_incident(incident_id: int, request: Request, payload: RevertRequest | None = None):
        actor = getattr(request.state, "actor", payload.operator if payload else None)
        if actor is None:
            raise HTTPException(422, "Operator required")
        try:
            return asdict(request_reversal(incident_id, actor))
        except act.PolicyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/incidents/{incident_id}/revert")
    def revert_form(incident_id: int, request: Request, operator: str | None = Form(None)):
        actor = getattr(request.state, "actor", operator)
        if actor is None:
            raise HTTPException(422, "Operator required")
        try:
            request_reversal(incident_id, actor,
                             check_exists=False)
        except act.PolicyError:
            pass
        return RedirectResponse("/", status_code=303)

    @app.post("/incidents/{incident_id}/triage")
    def triage_form(incident_id: int):
        with ingress_lock, session(engine) as conn:
            try:
                triage_incident(conn, incident_id)
            except KeyError:
                pass
        return RedirectResponse("/", status_code=303)

    @app.post("/api/reconcile")
    def reconcile_endpoint():
        with ingress_lock:
            return act.reconcile_engine(engine, connector)

    @app.get("/api/connector/state")
    def connector_state_endpoint():
        with ingress_lock, engine.connect() as conn:
            try:
                state = connector(conn).all_state()
            except ConnectorError as exc:
                raise HTTPException(503, "Firewall state unavailable") from exc
            return {"simulated": simulated, "connector": mode, "notice": notice,
                    "containment_paused": act.containment_paused(),
                    "knobs": get_knobs(conn) if simulated else {}, "state": state}

    @app.get("/api/actions")
    def list_actions(incident_id: int | None = None,
                     status: str | None = None, kind: str | None = None,
                     limit: int = Query(default=200, ge=1, le=1000)):
        stmt = (
            select(
                actions,
                approvals.c.operator,
                approvals.c.target_ip,
                approvals.c.scope_segment,
                approvals.c.ttl_seconds,
                approvals.c.valid_until,
            )
            .select_from(actions.outerjoin(
                approvals, approvals.c.id == actions.c.approval_id))
            .order_by(actions.c.id.desc())
            .limit(limit)
        )
        conds = []
        if incident_id is not None:
            conds.append(actions.c.incident_id == incident_id)
        if status is not None:
            conds.append(actions.c.status == status)
        if kind is not None:
            conds.append(actions.c.kind == kind)
        if conds:
            stmt = stmt.where(and_(*conds))
        with ingress_lock, engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [dict(row) for row in rows]

    @app.get("/api/assets/{asset_id}")
    def asset_detail(asset_id: int):
        with ingress_lock, engine.connect() as conn:
            row = conn.execute(
                select(assets).where(assets.c.id == asset_id)).first()
            if row is None:
                raise HTTPException(404, "asset not found")
            binds = conn.execute(
                select(bindings).where(bindings.c.asset_id == asset_id)
                .order_by(bindings.c.valid_from)).all()
        payload = dict(row._mapping)
        payload["bindings"] = [dict(b._mapping) for b in binds]
        return payload

    @app.get("/api/audit")
    def audit_endpoint(actor: str | None = None, event: str | None = None,
                       entity: str | None = None, entity_id: str | None = None,
                       limit: int = Query(default=200, ge=1, le=1000),
                       offset: int = Query(default=0, ge=0)):
        stmt = (
            select(audit_log)
            .order_by(audit_log.c.id.desc())
            .limit(limit)
            .offset(offset)
        )
        conds = []
        if actor is not None:
            conds.append(audit_log.c.actor == actor)
        if event is not None:
            conds.append(audit_log.c.event == event)
        if entity is not None:
            conds.append(audit_log.c.entity == entity)
        if entity_id is not None:
            conds.append(audit_log.c.entity_id == entity_id)
        if conds:
            stmt = stmt.where(and_(*conds))
        with ingress_lock, engine.connect() as conn:
            rows = conn.execute(stmt).all()
            return [dict(r._mapping) for r in rows]

    return app


def dossier_ready(incident_actions) -> bool:
    for action in reversed(incident_actions):
        # A failed simulator apply leaves the previous reversal in effect.
        if action["kind"] == "contain" and action["status"] == "failed":
            continue
        return action["kind"] == "revert" and action["status"] == "reverted"
    return False


def detail_payload(conn: Connection, incident_id: int) -> dict:
    inc = conn.execute(
        select(incidents).where(incidents.c.id == incident_id)).first()
    if inc is None:
        return {"error": "incidente inexistente"}
    evidence = conn.execute(
        select(observations)
        .join(incident_evidence,
              incident_evidence.c.observation_id == observations.c.id)
        .where(incident_evidence.c.incident_id == incident_id)
        .order_by(observations.c.observed_at)).all()
    acts = conn.execute(
        select(actions).where(actions.c.incident_id == incident_id)
        .order_by(actions.c.id)).all()
    events = conn.execute(
        select(action_events)
        .join(actions, action_events.c.action_id == actions.c.id)
        .where(actions.c.incident_id == incident_id)
        .order_by(action_events.c.id)).all()
    asset = None
    if inc.asset_id is not None:
        row = conn.execute(
            select(assets).where(assets.c.id == inc.asset_id)).first()
        asset = dict(row._mapping) if row else None
    apprs = conn.execute(
        select(approvals).where(approvals.c.incident_id == incident_id)
        .order_by(approvals.c.id)).all()
    return {
        "incident": dict(inc._mapping), "asset": asset,
        "evidence": [dict(e._mapping) for e in evidence],
        "actions": [dict(a._mapping) for a in acts],
        "reviews": [dict(row) for row in conn.execute(
            select(action_reviews).join(actions).where(actions.c.incident_id == incident_id)
        ).mappings()],
        "action_events": [dict(e._mapping) for e in events],
        "approvals": [dict(a._mapping) for a in apprs],
    }


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  background: #0d1117; color: #c9d1d9; margin: 0; font-size: 13px; }
header { padding: 14px 20px; border-bottom: 1px solid #21262d; }
h1 { font-size: 16px; margin: 0; }
.banner { background: #3d2c00; border: 1px solid #9e6a03; color: #f0c040;
  padding: 8px 20px; font-size: 12px; }
main { display: grid; grid-template-columns: 2fr 1fr; gap: 16px;
  padding: 16px 20px; }
.card { border: 1px solid #21262d; border-radius: 6px; padding: 12px;
  margin-bottom: 12px; background: #161b22; }
.card h2 { font-size: 13px; margin: 0 0 8px; }
.tag { display: inline-block; padding: 1px 6px; border-radius: 4px;
  font-size: 11px; border: 1px solid #30363d; margin-right: 4px; }
.tag.high { color: #ff7b72; border-color: #ff7b72; }
.tag.medium { color: #f0c040; border-color: #9e6a03; }
.tag.low { color: #7ee787; border-color: #238636; }
.tag.review { color: #d2a8ff; border-color: #8957e5; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
.dossier-link { display: inline-block; margin: 4px 8px 4px 0; padding: 5px 9px;
  border: 1px solid #58a6ff; border-radius: 4px; color: #a5d6ff; }
.dossier-link:hover { background: #1b3655; }
th, td { text-align: left; padding: 4px 6px; border-bottom: 1px solid
  #21262d; vertical-align: top; }
th { color: #8b949e; font-weight: normal; }
form { display: inline; }
input, select, button { background: #0d1117; color: #c9d1d9;
  border: 1px solid #30363d; border-radius: 4px; padding: 3px 8px;
  font: inherit; font-size: 12px; }
button { cursor: pointer; background: #21262d; }
button:hover { border-color: #8b949e; }
.muted { color: #8b949e; }
.ev { font-size: 11px; }
ul.timeline { margin: 6px 0; padding-left: 16px; }
"""

STATUS_TAGS = {
    "high": "high", "medium": "medium", "low": "low",
    "contained": "low", "verified": "low", "blocked": "high",
    "failed": "high", "indeterminate": "medium", "open": "medium",
    "pending": "medium", "applied": "medium", "reverted": "low",
    "reverting": "medium", "resolved": "low",
}


def esc(v) -> str:
    return html.escape("" if v is None else str(v))


def tag(text: str, cls: str = "") -> str:
    return f'<span class="tag {cls}">{esc(text)}</span>'


def render_panel(
    conn: Connection, request: Request, connector=None, notice=SIM_BANNER, *,
    demo_enabled=False, paused=False,
) -> str:
    incs = conn.execute(
        select(incidents).order_by(incidents.c.id.desc())).all()
    state = (connector or SimConnector(conn)).all_state()
    simulated = connector is None or isinstance(connector, SimConnector)
    knobs = get_knobs(conn) if simulated else {}
    audits = conn.execute(
        select(audit_log).order_by(audit_log.c.id.desc()).limit(30)).all()
    pending_events = conn.execute(
        select(event_jobs.c.observation_id, observations.c.segment,
               observations.c.src_ip, observations.c.observed_at)
        .join(observations, observations.c.id == event_jobs.c.observation_id)
        .where(event_jobs.c.completed_at.is_(None), event_jobs.c.failed.is_(False))
        .order_by(event_jobs.c.observation_id.desc())
        .limit(30)
    ).all()
    flash = request.query_params.get("msg", "")
    browser_session = getattr(request.state, "panel_session", None) is not None

    parts = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        "<title>Noid · laboratorio</title>",
        f"<style>{CSS}</style></head><body>",
        "<header><h1>Noid · painel de laboratorio</h1>",
        "<p><a href='/demo/post-incident'>Demo pós-incidente</a></p>" if demo_enabled else "",
        "<form method='post' action='/panel/logout'><button>Sair</button></form>"
        if browser_session else "",
        "</header>",
    ]
    if simulated:
        parts.append("<nav class='card'><a class='dossier-link' href='/readiness'>"
                     "Gerar relatório de prontidão</a></nav>")
    parts.extend([
        f"<div class='banner'>&#9888; {esc(notice)}</div>",
        "<main><section>",
    ])
    if flash:
        parts.append(f"<div class='card'>{esc(flash)}</div>")
    if paused:
        parts.append("<p class='card'>Contenção pausada.</p>")
    parts.append("<div class='card'><h2>Eventos pendentes de ingestão</h2>")
    if pending_events:
        parts.append("<table><tr><th>Evento</th><th>Segmento</th>"
                     "<th>Origem</th><th>Observado em</th></tr>")
        for event in pending_events:
            parts.append(f"<tr><td>#{event.observation_id}</td><td>{esc(event.segment)}</td>"
                         f"<td>{esc(event.src_ip)}</td><td>{esc(event.observed_at)}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p>Nenhum evento pendente de ingestão.</p>")
    parts.append("</div>")
    if simulated:
        parts.append(render_demo_scenarios())
    if not incs:
        parts.append("<div class='card'><h2>Nenhum incidente</h2>"
                     "<p class='muted'>Rode <code>noid replay</code>.</p></div>")

    for inc in incs:
        parts.append(render_incident_card(
            conn, inc, simulated, paused=paused, operator=getattr(request.state, "actor", None),
        ))

    parts.append("</section><aside>")
    label = "simulado" if simulated else "nftables"
    parts.append(f"<div class='card'><h2>Estado do conector ({label})</h2>")
    if state:
        parts.append("<table><tr><th>regra</th><th>alvo</th>"
                     "<th>acao</th><th>ate</th></tr>")
        for s in state:
            parts.append(
                f"<tr><td>{esc(s['rule_id'])}</td>"
                f"<td>{esc(s['ip'])} / {esc(s['segment'])}</td>"
                f"<td>{esc(s['action'])}</td>"
                f"<td>{esc(s['valid_until'])}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class='muted'>nenhuma regra aplicada.</p>")
    if simulated:
        parts.append(f"<p class='muted ev'>knobs: {esc(json.dumps(knobs))}</p>")
    parts.append("</div>")

    parts.append("<div class='card'><h2>Trilha de auditoria</h2>"
                 "<ul class='timeline ev'>")
    for a in audits:
        parts.append(
            f"<li>{esc(a.at)} · {esc(a.actor)} · {esc(a.event)} "
            f"{esc(a.entity)}/{esc(a.entity_id)}"
            + (f" — {esc(a.detail)}" if a.detail else "") + "</li>")
    parts.append("</ul></div></aside></main></body></html>")
    return "".join(parts)


def render_incident_card(
    conn: Connection, inc, simulated: bool, *, paused=False, operator: str | None = None,
) -> str:
    asset = None
    if inc.asset_id is not None:
        row = conn.execute(
            select(assets).where(assets.c.id == inc.asset_id)).first()
        asset = dict(row._mapping) if row else None

    evidence = conn.execute(
        select(observations)
        .join(incident_evidence,
              incident_evidence.c.observation_id == observations.c.id)
        .where(incident_evidence.c.incident_id == inc.id)
        .order_by(observations.c.observed_at)).all()
    acts = conn.execute(
        select(actions).where(actions.c.incident_id == inc.id)
        .order_by(actions.c.id)).all()
    events = conn.execute(
        select(action_events)
        .join(actions, action_events.c.action_id == actions.c.id)
        .where(actions.c.incident_id == inc.id)
        .order_by(action_events.c.id)).all()

    p = ["<div class='card'>"]
    p.append(f"<h2>Incidente #{inc.id} · {esc(inc.signature)}</h2>")

    if asset:
        protected = " · PROTEGIDO" if asset["protected"] else ""
        p.append(
            f"<p>Ativo: <b>#{asset['id']} {esc(asset['name'])}</b> "
            f"({esc(asset['asset_type'])}, criticidade "
            f"{esc(asset['criticality'])}{protected}) · "
            f"Segmento: {esc(inc.segment)} · Origem: {esc(inc.src_ip)}</p>")
    else:
        p.append(f"<p>Ativo: <b>nao identificado</b> · "
                 f"Segmento: {esc(inc.segment)} · "
                 f"Origem: {esc(inc.src_ip)}</p>")

    p.append(
        f"<p>{tag('prioridade ' + inc.priority, inc.priority)} "
        f"{tag(STATUS_LABEL.get(inc.status, inc.status), inc.status)} "
        f"{tag(TRIAGE_LABEL.get(inc.triage_status, inc.triage_status))}")
    if inc.needs_review:
        p.append(tag(f"revisao: {inc.review_reason}", "review"))
    p.append("</p>")

    p.append(f"<p><b>Motivo da suspeita:</b> {esc(inc.reason)}</p>")
    p.append(f"<p class='muted'>Janela {esc(inc.window_start)} → "
             f"{esc(inc.window_end)} · regra {esc(inc.rule_version)}</p>")

    p.append("<h2>Evidencias</h2><table>"
             "<tr><th>obs</th><th>instante</th><th>origem</th>"
             "<th>destino</th><th>proto</th></tr>")
    for e in evidence:
        p.append(
            f"<tr><td>#{e.id}</td><td>{esc(e.observed_at)}</td>"
            f"<td>{esc(e.src_ip)}</td>"
            f"<td>{esc(e.dest_ip)}:{esc(e.dest_port)}</td>"
            f"<td>{esc(e.proto)}</td></tr>")
    p.append("</table>")

    if acts:
        p.append("<h2>Acoes</h2><table><tr><th>id</th><th>tipo</th>"
                 "<th>estado</th><th>tent.</th><th>regra</th>"
                 "<th>erro</th></tr>")
        for a in acts:
            label = STATUS_LABEL.get(a.status, a.status)
            p.append(
                f"<tr><td>#{a.id}</td><td>{esc(a.kind)}</td>"
                f"<td>{tag(label, STATUS_TAGS.get(a.status, ''))}</td>"
                f"<td>{a.attempts}</td>"
                f"<td>{esc(a.connector_rule_id)}</td>"
                f"<td class='muted'>{esc(a.last_error)}</td></tr>")
        p.append("</table>")
        p.append("<ul class='timeline ev'>")
        for ev in events:
            p.append(f"<li>{esc(ev.at)} · {esc(ev.event)}"
                     + (f" — {esc(ev.detail)}" if ev.detail else "")
                     + "</li>")
        p.append("</ul>")

    if simulated and dossier_ready([row._mapping for row in acts]):
        url = f"/incidents/{inc.id}/dossier"
        p.append(
            f"<p><a class='dossier-link' href='{url}' target='_blank' "
            "rel='noopener'>Abrir dossiê</a>"
            f"<a class='dossier-link' href='{url}?download=1'>Baixar HTML</a></p>"
        )

    triage = json.loads(inc.triage_json) if inc.triage_json else None
    if triage:
        p.append("<h2>Triagem do modelo</h2>"
                 f"<p class='ev'>{esc(triage.get('summary'))}<br>"
                 f"{esc(triage.get('suspicion_reason'))}<br>"
                 f"recomendacao: {esc(triage.get('recommendation'))}</p>")

    if inc.status in ("open", "contained"):
        operator_field = (f"<span>Operador: {esc(operator)}</span> " if operator is not None
                          else "<input name='operator' placeholder='operador' required> ")
        p.append("<p>")
        if simulated and not paused and not inc.needs_review and inc.status == "open":
            p.append(
                f"<form method='post' action='/incidents/{inc.id}/approve'>"
                f"{operator_field}"
                "<select name='ttl_seconds'>"
                "<option value='900'>15 min</option>"
                "<option value='1800' selected>30 min</option>"
                "<option value='3600'>1 h</option>"
                "<option value='45'>45 s (expira na demo)</option>"
                "</select> "
                "<button type='submit'>Aprovar contencao</button></form> ")
        if inc.status == "contained":
            p.append(
                f"<form method='post' action='/incidents/{inc.id}/revert'>"
                f"{operator_field}"
                "<button type='submit'>Reverter contencao</button></form> ")
        if inc.triage_status != "ok":
            p.append(
                f"<form method='post' action='/incidents/{inc.id}/triage'>"
                "<button type='submit'>Rodar triagem (modelo)</button>"
                "</form>")
        p.append("</p>")
    p.append("</div>")
    return "".join(p)
