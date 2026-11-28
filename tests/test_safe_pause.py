"""Containment pause behavior through the authenticated API and worker."""

from fastapi.testclient import TestClient
from sqlalchemy import select

from noid.actions import approve, execute_contain
from noid.connector import SimConnector
from noid.db import actions, incidents, session

from test_secured_worker import ALERT, LEASE, auth, processed_event, secured_app


def seed_containment(engine, *, active=False):
    with session(engine) as conn:
        incident_id = conn.scalar(select(incidents.c.id).where(
            incidents.c.src_ip == LEASE["ip"],
            incidents.c.segment == LEASE["segment"],
        ))
        approval_id = approve(conn, incident_id, "operator-01", 1800, "pause-test")
        action_id = conn.scalar(select(actions.c.id).where(
            actions.c.approval_id == approval_id,
        ))
        if active:
            outcome = execute_contain(conn, action_id, SimConnector(conn))
            assert outcome.status == "verified"
    return incident_id, action_id


def post_alert(client):
    lease = client.post("/api/device-observations/dhcp", json=LEASE, headers=auth("dhcp"))
    assert lease.status_code in (200, 201), lease.text
    accepted = client.post("/api/events/suricata", json=ALERT, headers=auth("suricata"))
    assert accepted.status_code == 201, accepted.text
    return processed_event(client, f"/api/events/{accepted.json()['event_id']}")


def test_pause_preserves_authorized_action_until_resumed(replayed, secured_app, monkeypatch):
    incident_id, action_id = seed_containment(replayed)
    incident_url = f"/api/incidents/{incident_id}"

    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")
    with TestClient(secured_app()) as client:
        # A processed alert proves the background worker had a chance to reconcile.
        post_alert(client)
        response = client.post("/api/reconcile", headers=auth("operator"))
        assert response.status_code == 200, response.text

        detail = client.get(incident_url, headers=auth("operator")).json()
        pending, = detail["actions"]
        assert (pending["id"], pending["status"], pending["attempts"]) == (
            action_id, "pending", 0,
        )
        assert client.get("/api/connector/state", headers=auth("operator")).json()["state"] == []

    monkeypatch.delenv("NOID_PAUSE_CONTAINMENT")
    with TestClient(secured_app()) as client:
        response = client.post("/api/reconcile", headers=auth("operator"))
        assert response.status_code == 200, response.text
        detail = client.get(incident_url, headers=auth("operator")).json()
        resumed, = detail["actions"]
        assert (resumed["id"], resumed["status"], resumed["attempts"]) == (
            action_id, "verified", 1,
        )


def test_pause_keeps_authenticated_manual_reversal_available(replayed, secured_app, monkeypatch):
    incident_id, action_id = seed_containment(replayed, active=True)
    revert_url = f"/api/incidents/{incident_id}/revert"

    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")
    with TestClient(secured_app()) as client:
        state_url = "/api/connector/state"
        assert len(client.get(state_url, headers=auth("operator")).json()["state"]) == 1
        assert client.post(revert_url, headers=auth("suricata")).status_code == 403
        response = client.post(revert_url, headers=auth("operator"))
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "reverted"
        detail = client.get(f"/api/incidents/{incident_id}", headers=auth("operator")).json()
        contain, reversal = detail["actions"]
        assert contain["id"] == reversal["reverts_action_id"] == action_id
        assert contain["status"] == reversal["status"] == "reverted"
        assert client.get(state_url, headers=auth("operator")).json()["state"] == []


def test_pause_processes_alert_without_automatic_approval(secured_app, monkeypatch):
    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")
    with TestClient(secured_app()) as client:
        event = post_alert(client)
        detail = client.get(f"/api/incidents/{event['incident_id']}", headers=auth("operator")).json()
        assert detail["incident"]["status"] == "open"
        assert detail["actions"] == []
