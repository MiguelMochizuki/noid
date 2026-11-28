"""Containment pause behavior through the authenticated API and worker."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from noid.actions import approve, execute_contain, reconcile_engine
from noid.connector import SimConnector
from noid.db import actions, approvals, incidents, session, utcnow
from noid.nft_connector import NftConnector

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



@pytest.mark.parametrize("kernel_state", ["owned", "absent", "unowned"])
def test_native_pause_reconciles_only_an_owned_rule(replayed, monkeypatch, kernel_state):
    incident_id, action_id = seed_containment(replayed)
    connector = NftConnector(LEASE["segment"], 8080)
    rule_id = f"nft-v4-{LEASE['ip']}-{action_id}"
    with session(replayed) as conn:
        conn.execute(update(actions).where(actions.c.id == action_id).values(attempts=1))

    owner = action_id if kernel_state == "owned" else action_id + 100
    observed_rules = [] if kernel_state == "absent" else [{
        "ip": LEASE["ip"], "segment": LEASE["segment"], "action": "contain",
        "rule_id": f"nft-v4-{LEASE['ip']}-{owner}", "applied_by": f"noid:action-{owner}",
    }]
    reads = []

    def read_state():
        reads.append(True)
        return observed_rules

    def reject_firewall_write(*args, **kwargs):
        pytest.fail(f"Paused reconciliation called the firewall command: {args!r}")

    monkeypatch.setattr(connector, "all_state", read_state)
    monkeypatch.setattr(connector, "_run", reject_firewall_write)
    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")

    report = reconcile_engine(replayed, lambda _: connector)
    assert reads
    assert report["retried"] == 0
    owns_rule = kernel_state == "owned"
    assert report["verified"] == int(owns_rule)
    assert report["still_pending"] == ([] if owns_rule else [action_id])
    with session(replayed) as conn:
        action = conn.execute(select(actions).where(actions.c.id == action_id)).one()
        incident = conn.execute(select(incidents).where(incidents.c.id == incident_id)).one()
        assert action.attempts == 1
        assert action.status == ("verified" if owns_rule else "pending")
        assert action.connector_rule_id == (rule_id if owns_rule else None)
        assert incident.status == ("contained" if owns_rule else "open")


def test_native_pause_reverts_an_owned_rule_after_authorization_expires(replayed, monkeypatch):
    incident_id, action_id = seed_containment(replayed)
    connector = NftConnector(LEASE["segment"], 8080)
    rule_id = f"nft-v4-{LEASE['ip']}-{action_id}"
    rules = [{
        "ip": LEASE["ip"], "segment": LEASE["segment"], "action": "contain",
        "rule_id": rule_id, "applied_by": f"noid:action-{action_id}",
    }]
    with session(replayed) as conn:
        expired_at = utcnow() - timedelta(seconds=1)
        approval_id = conn.scalar(select(actions.c.approval_id).where(actions.c.id == action_id))
        conn.execute(update(approvals).where(approvals.c.id == approval_id)
                     .values(valid_until=expired_at))
        conn.execute(update(actions).where(actions.c.id == action_id)
                     .values(expires_at=expired_at))

    def remove(removed_rule_id):
        assert removed_rule_id == rule_id
        rules.clear()

    def reject_firewall_write(*args, **kwargs):
        pytest.fail(f"Unexpected firewall command: {args!r}")

    monkeypatch.setattr(connector, "all_state", lambda: list(rules))
    monkeypatch.setattr(connector, "remove", remove)
    monkeypatch.setattr(connector, "_run", reject_firewall_write)
    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")

    report = reconcile_engine(replayed, lambda _: connector)
    assert report["retried"] == 0
    assert report["expired_reverted"] == 1
    assert report["still_pending"] == []
    assert rules == []
    with session(replayed) as conn:
        containment, reversal = conn.execute(select(actions).order_by(actions.c.id)).all()
        assert containment.id == action_id
        assert containment.attempts == 0
        assert containment.status == reversal.status == "reverted"
        assert reversal.reverts_action_id == action_id
        assert conn.scalar(select(incidents.c.status).where(incidents.c.id == incident_id)) == "open"
