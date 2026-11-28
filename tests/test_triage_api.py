"""Triagem: modelo indisponivel nao trava o incidente; resposta validada.
API: painel expõe banner de conector simulado e fluxo aprovar/reverter."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from noid.api import create_app
from noid.db import connector_state, incidents, session
from noid.triage import triage_incident


def _incident_id(conn, src_ip, segment="iot-cam"):
    return conn.execute(
        select(incidents.c.id).where(
            incidents.c.src_ip == src_ip,
            incidents.c.segment == segment)).scalar_one()


def test_without_model_triage_answers_by_rules(replayed):
    with session(replayed) as conn:
        iid = _incident_id(conn, "10.20.30.41")
        r = triage_incident(conn, iid, model_url="")
        assert r.status == "rules_only"
        assert r.output.recommendation in ("contain", "investigate", "dismiss")
        assert r.output.evidence_refs and r.output.suspicion_reason
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.triage_status == "rules_only" and json.loads(inc.triage_json)["summary"]
        assert inc.status == "open"          # segue triavel pelo operador


def test_model_unavailable_keeps_incident_usable(replayed, monkeypatch):
    def down(*a, **k):
        raise httpx.ConnectError("sem modelo")
    monkeypatch.setattr(httpx, "post", down)
    with session(replayed) as conn:
        iid = _incident_id(conn, "10.20.30.41")
        r = triage_incident(conn, iid, model_url="http://modelo-fora")
        assert r.status == "model_unavailable"
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.triage_status == "model_unavailable"
        assert inc.status == "open"


def test_model_response_is_validated(replayed, monkeypatch):
    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"response": json.dumps({
                "summary": "beacon periodico p/ IP externo",
                "suspicion_reason": "destino fixo e porta incomum",
                "evidence_refs": [1, 2],
                "recommendation": "contain"})}

    monkeypatch.setattr(httpx, "post", lambda *a, **k: FakeResp())
    with session(replayed) as conn:
        iid = _incident_id(conn, "10.20.30.41")
        r = triage_incident(conn, iid, model_url="http://fake-llm")
        assert r.status == "ok"
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.triage_status == "ok"
        triage = json.loads(inc.triage_json)
        assert triage["recommendation"] == "contain"
        assert "hipotese do modelo" in inc.reason


def test_model_garbage_marks_failed_not_crash(replayed, monkeypatch):
    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"response": "definitivamente nao e JSON"}

    monkeypatch.setattr(httpx, "post", lambda *a, **k: FakeResp())
    with session(replayed) as conn:
        iid = _incident_id(conn, "10.20.30.41")
        r = triage_incident(conn, iid, model_url="http://fake-llm")
        assert r.status == "model_unavailable" or r.status == "failed"
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.status == "open"


def test_panel_lists_incidents_and_sim_banner(replayed):
    client = TestClient(create_app(replayed))
    resp = client.get("/")
    assert resp.status_code == 200
    assert "CONECTOR SIMULADO" in resp.text
    assert "cam-01" in resp.text
    assert "identidade ambigua" in resp.text

    api = client.get("/api/incidents")
    assert len(api.json()) == 8


def test_approve_and_revert_via_panel(replayed):
    client = TestClient(create_app(replayed))
    with replayed.connect() as conn:
        iid = _incident_id(conn, "10.20.30.41")

    resp = client.post(f"/incidents/{iid}/approve",
                       data={"operator": "ana", "ttl_seconds": "1800"},
                       follow_redirects=False)
    assert resp.status_code == 303
    with replayed.connect() as conn:
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.status == "contained"
        assert conn.execute(
            select(connector_state)).all() != []

    state = client.get("/api/connector/state").json()
    assert state["simulated"] is True
    assert state["state"][0]["ip"] == "10.20.30.41"

    resp = client.post(f"/incidents/{iid}/revert",
                       data={"operator": "ana"}, follow_redirects=False)
    assert resp.status_code == 303
    with replayed.connect() as conn:
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.status == "open"
        assert conn.execute(select(connector_state)).all() == []
