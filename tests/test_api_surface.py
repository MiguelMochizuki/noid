"""Cobertura da superficie JSON da API: eventos, fluxos, incidentes,
acoes, assets, auditoria, aprovacao, triagem e resolucao."""

import pytest
from fastapi.testclient import TestClient

from noid.api import create_app


@pytest.fixture()
def client(replayed, monkeypatch):
    for key in (
        "NOID_AUTO_REMEDIATE",
        "NOID_AUTO_REMEDIATE_DEVICE",
        "NOID_AUTO_REMEDIATE_SIGNATURE",
    ):
        monkeypatch.delenv(key, raising=False)
    with TestClient(create_app(replayed)) as test_client:
        yield test_client


def _open_incident(client, *, asset_id=None):
    incidents = client.get(
        "/api/incidents",
        params={"status": "open", "needs_review": "false"},
    ).json()
    assert incidents
    if asset_id is not None:
        incidents = [i for i in incidents if i["asset_id"] == asset_id]
        assert incidents
    return incidents[0]


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "ok"
    assert body["simulated"] is True
    assert body["connector"] == "sim"


def test_events_list(client):
    response = client.get("/api/events")
    assert response.status_code == 200, response.text
    events = response.json()
    assert len(events) == 9
    assert all(event["job_status"] is None for event in events)
    assert all("observed_at" in event and "src_ip" in event for event in events)

    iot = client.get("/api/events", params={"segment": "iot-cam"}).json()
    assert iot and all(e["segment"] == "iot-cam" for e in iot)
    assert client.get(
        "/api/events", params={"segment": "no-such-segment"}).json() == []
    assert client.get(
        "/api/events", params={"incident_id": 1}).json() == []


def test_flows_list_and_ingest(client):
    assert client.get("/api/flows").json() == []

    flow = {
        "ts_start": "2026-11-28T12:30:00",
        "src_ip": "10.20.30.41",
        "dst_ip": "203.0.113.9",
        "src_port": 51041,
        "dst_port": 4444,
        "proto": "TCP",
        "packets": 5,
        "bytes": 500,
        "duration_s": 1.5,
        "segment": "iot-cam",
    }
    response = client.post("/api/flows", json={"flows": [flow]})
    assert response.status_code == 201, response.text

    rows = client.get("/api/flows").json()
    assert len(rows) == 1
    assert rows[0]["src_ip"] == "10.20.30.41"
    assert rows[0]["dst_ip"] == "203.0.113.9"
    assert rows[0]["proto"] == "TCP"

    assert client.get(
        "/api/flows", params={"src_ip": "10.20.30.41"}).json() != []
    assert client.get(
        "/api/flows", params={"src_ip": "192.0.2.1"}).json() == []
    assert client.get(
        "/api/flows", params={"proto": "UDP"}).json() == []


def test_incidents_filters(client):
    response = client.get(
        "/api/incidents", params={"status": "open", "needs_review": "false"})
    assert response.status_code == 200, response.text
    incidents = response.json()
    assert incidents
    assert all(i["status"] == "open" and not i["needs_review"]
               for i in incidents)

    assert client.get(
        "/api/incidents", params={"status": "resolved"}).json() == []
    review = client.get(
        "/api/incidents", params={"needs_review": "true"}).json()
    assert review and all(i["needs_review"] for i in review)
    high = client.get("/api/incidents", params={"priority": "high"}).json()
    assert high and all(i["priority"] == "high" for i in high)
    limited = client.get("/api/incidents", params={"limit": 2}).json()
    assert len(limited) == 2


def test_incident_detail_includes_approvals(client):
    incident = _open_incident(client)
    response = client.get(f"/api/incidents/{incident['id']}")
    assert response.status_code == 200, response.text
    detail = response.json()
    assert "approvals" in detail
    assert detail["approvals"] == []


def test_incident_timeline(client):
    incident = _open_incident(client)
    iid = incident["id"]
    response = client.get(f"/api/incidents/{iid}/timeline")
    assert response.status_code == 200, response.text
    items = response.json()
    assert isinstance(items, list) and items
    assert all("at" in item and "source" in item for item in items)
    assert any(item["source"] == "audit" for item in items)
    ats = [item["at"] for item in items]
    assert ats == sorted(ats)
    assert client.get("/api/incidents/99999/timeline").status_code == 404


def test_actions_list(client):
    response = client.get("/api/actions")
    assert response.status_code == 200, response.text
    assert response.json() == []

    incident = _open_incident(client, asset_id=1)  # cam-01, nao protegido
    approved = client.post(
        f"/api/incidents/{incident['id']}/approve",
        json={"operator": "ana", "ttl_seconds": 900})
    assert approved.status_code == 200, approved.text

    actions = client.get(
        "/api/actions", params={"incident_id": incident["id"]}).json()
    assert len(actions) == 1
    action = actions[0]
    assert action["kind"] == "contain"
    assert action["status"] == "verified"
    assert action["operator"] == "ana"
    assert action["target_ip"] == incident["src_ip"]
    assert action["ttl_seconds"] == 900

    assert client.get(
        "/api/actions", params={"incident_id": incident["id"],
                                "kind": "revert"}).json() == []
    assert client.get("/api/actions", params={"status": "failed"}).json() == []


def test_asset_detail(client):
    response = client.get("/api/assets/1")
    assert response.status_code == 200, response.text
    asset = response.json()
    assert asset["name"] == "cam-01"
    assert isinstance(asset["bindings"], list)
    assert asset["bindings"]
    assert all("ip" in b and "segment" in b for b in asset["bindings"])
    assert client.get("/api/assets/99999").status_code == 404


def test_audit_filters(client):
    response = client.get(
        "/api/audit", params={"event": "incident_opened", "limit": 3})
    assert response.status_code == 200, response.text
    rows = response.json()
    assert rows and len(rows) <= 3
    assert all(row["event"] == "incident_opened" for row in rows)

    assert client.get(
        "/api/audit", params={"event": "no-such-event"}).json() == []
    entity = client.get(
        "/api/audit", params={"entity": "incident"}).json()
    assert entity and all(row["entity"] == "incident" for row in entity)
    by_actor = client.get("/api/audit", params={"actor": "noid"}).json()
    assert by_actor and all(row["actor"] == "noid" for row in by_actor)


def test_approve_json_dedup_and_refusals(client):
    incident = _open_incident(client, asset_id=1)
    iid = incident["id"]

    missing = client.post(f"/api/incidents/{iid}/approve", json={})
    assert missing.status_code == 422, missing.text

    response = client.post(
        f"/api/incidents/{iid}/approve",
        json={"operator": "ana", "ttl_seconds": 900})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True
    assert body["status"] == "verified"
    assert body["action_id"] is not None

    detail = client.get(f"/api/incidents/{iid}").json()
    contain = [a for a in detail["actions"] if a["kind"] == "contain"]
    assert len(contain) == 1
    assert contain[0]["status"] == "verified"
    assert detail["incident"]["status"] == "contained"
    assert detail["approvals"][0]["operator"] == "ana"

    again = client.post(
        f"/api/incidents/{iid}/approve",
        json={"operator": "ana", "ttl_seconds": 900})
    assert again.status_code == 200, again.text
    assert again.json()["approval_id"] == body["approval_id"]
    assert len(client.get(f"/api/incidents/{iid}").json()["actions"]) == 1

    protected = _open_incident(client, asset_id=8)  # plc-01
    refused = client.post(
        f"/api/incidents/{protected['id']}/approve",
        json={"operator": "bia"})
    assert refused.status_code == 409, refused.text
    assert client.post(
        "/api/incidents/99999/approve", json={"operator": "bia"}
    ).status_code == 404


def test_resolve_requires_revert_then_is_idempotent(client):
    incident = _open_incident(client, asset_id=1)
    iid = incident["id"]

    assert client.post(
        f"/api/incidents/{iid}/approve",
        json={"operator": "ana"}).status_code == 200

    blocked = client.post(
        f"/api/incidents/{iid}/resolve", json={"operator": "ana"})
    assert blocked.status_code == 409, blocked.text

    reverted = client.post(
        f"/api/incidents/{iid}/revert", json={"operator": "ana"})
    assert reverted.status_code == 200, reverted.text

    resolved = client.post(
        f"/api/incidents/{iid}/resolve",
        json={"operator": "ana", "note": "falso positivo confirmado"})
    assert resolved.status_code == 200, resolved.text
    assert resolved.json() == {"incident_id": iid, "status": "resolved"}

    again = client.post(
        f"/api/incidents/{iid}/resolve", json={"operator": "bia"})
    assert again.status_code == 200
    assert again.json()["status"] == "resolved"

    detail = client.get(f"/api/incidents/{iid}").json()
    assert detail["incident"]["status"] == "resolved"

    assert client.post(
        "/api/incidents/99999/resolve", json={"operator": "ana"}
    ).status_code == 404
    assert client.post(
        f"/api/incidents/{iid}/resolve", json={}
    ).status_code == 422


def test_triage_endpoint(client):
    incident = _open_incident(client)
    response = client.post(f"/api/incidents/{incident['id']}/triage")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["incident_id"] == incident["id"]
    assert body["status"] in (
        "ok", "model_unavailable", "failed", "rules_only")
    assert client.post("/api/incidents/99999/triage").status_code == 404
