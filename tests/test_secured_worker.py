"""HTTP contract for the authenticated, durable alert worker."""

import json
from time import monotonic, sleep

import pytest
from fastapi.testclient import TestClient

from noid.api import create_app
from noid.connector import set_knob
from noid.db import session
from noid.ingest import load_inventory

from conftest import FIXTURES

ACCESS = {
    "site": "lab",
    "suricata": {"sensor-01": "test-suricata-token-for-qa"},
    "dhcp": {"dhcp-01": "test-dhcp-token-for-qa-only"},
    "operator": {"operator-01": "test-operator-token-for-qa"},
}
LEASE = {
    "asset": "cam-01",
    "mac": "02:00:5e:10:00:41",
    "segment": "iot-cam",
    "ip": "10.20.30.41",
    "valid_from": "2020-01-01T08:00:00Z",
}
ALERT = {
    "event_type": "alert", "segment": "iot-cam", "src_ip": "10.20.30.41",
    "timestamp": "2020-01-01T09:00:00Z",
    "alert": {"signature": "Synthetic worker test", "signature_id": 990014},
}


def auth(role):
    return {"Authorization": "Bearer " + next(iter(ACCESS[role].values()))}


@pytest.fixture
def secured_app(engine, monkeypatch):
    monkeypatch.setenv("NOID_ACCESS_JSON", json.dumps(ACCESS))
    monkeypatch.setenv("NOID_AUTO_REMEDIATE", "1")
    monkeypatch.setenv("NOID_AUTO_REMEDIATE_DEVICE", LEASE["asset"])
    monkeypatch.setenv("NOID_AUTO_REMEDIATE_SIGNATURE", ALERT["alert"]["signature"])
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
    return lambda: create_app(engine)


def processed_event(client, url):
    deadline = monotonic() + 4
    while monotonic() < deadline:
        response = client.get(url, headers=auth("operator"))
        assert response.status_code == 200, response.text
        event = response.json()
        if event["status"] == "processed":
            return event
        sleep(0.03)
    pytest.fail(f"Worker did not process {url}")


def test_workers_recover_persisted_job_and_verify_after_timeout(secured_app, engine):
    with session(engine) as conn:
        set_knob(conn, "timeout_after_write", 1)

    # TestClient without a lifespan accepts HTTP but leaves the worker stopped.
    ingress = TestClient(secured_app())
    lease = ingress.post("/api/device-observations/dhcp", json=LEASE, headers=auth("dhcp"))
    assert lease.status_code == 201, lease.text
    lease_retry = ingress.post("/api/device-observations/dhcp", json=LEASE, headers=auth("dhcp"))
    assert lease_retry.status_code == 200, lease_retry.text
    assert lease_retry.json()["receipt_id"] == lease.json()["receipt_id"]

    accepted = ingress.post("/api/events/suricata", json=ALERT, headers=auth("suricata"))
    assert accepted.status_code == 201, accepted.text
    event_id = accepted.json()["event_id"]
    url = f"/api/events/{event_id}"
    assert ingress.get(url, headers=auth("operator")).json()["status"] == "pending"
    ingress.close()

    with TestClient(secured_app()) as client:
        event = processed_event(client, url)

        incident_url = f"/api/incidents/{event['incident_id']}"
        detail = client.get(incident_url, headers=auth("operator")).json()
        contain, = detail["actions"]
        assert contain["status"] == "verified"
        assert contain["attempts"] == 1
        assert any(row["event"] == "timeout" for row in detail["action_events"])
        rules = client.get("/api/connector/state", headers=auth("operator")).json()["state"]
        assert len(rules) == 1

        revert = client.post(incident_url + "/revert", json={"operator": "spoofed"},
                             headers=auth("operator"))
        assert revert.status_code == 200, revert.text
        assert revert.json()["status"] == "reverted"
        audit = client.get("/api/audit", headers=auth("operator")).json()
        assert any(row["event"] == "revert_requested" and row["actor"] == "operator-01"
                   for row in audit)
        retry = client.post("/api/events/suricata", json=ALERT, headers=auth("suricata"))
        assert retry.status_code == 200
        assert retry.json()["event_id"] == event_id
        assert client.get("/api/connector/state", headers=auth("operator")).json()["state"] == []


def test_credentials_bind_roles_and_site(secured_app):
    with TestClient(secured_app()) as client:
        url = "/api/events/suricata"
        assert client.post(url, json=ALERT).status_code == 401
        assert client.post(url, json=ALERT, headers=auth("dhcp")).status_code == 403
        assert client.post(url, json={**ALERT, "site": "other"},
                           headers=auth("suricata")).status_code == 403
        assert client.get("/api/incidents", headers=auth("suricata")).status_code == 403
        assert client.get("/api/incidents", headers=auth("operator")).json() == []


def test_worker_revalidates_lease_after_ip_reassignment(secured_app):
    ingress = TestClient(secured_app())
    historical = ingress.post(
        "/api/device-observations/dhcp",
        json={**LEASE, "valid_to": "2020-01-02T00:00:00Z"},
        headers=auth("dhcp"),
    )
    assert historical.status_code == 201, historical.text
    alert = ingress.post("/api/events/suricata", json=ALERT, headers=auth("suricata"))
    assert alert.status_code == 201, alert.text
    current = ingress.post(
        "/api/device-observations/dhcp",
        json={**LEASE, "asset": "cam-02", "mac": "02:00:5e:10:00:42",
              "valid_from": "2020-01-02T00:00:00Z"},
        headers=auth("dhcp"),
    )
    assert current.status_code == 201, current.text
    ingress.close()

    with TestClient(secured_app()) as client:
        event = processed_event(client, f"/api/events/{alert.json()['event_id']}")
        detail = client.get(f"/api/incidents/{event['incident_id']}",
                            headers=auth("operator")).json()
        assert detail["asset"]["name"] == "cam-01"
        assert detail["incident"]["needs_review"]
        action, = detail["actions"]
        assert action["status"] == "blocked"
        assert client.get("/api/connector/state", headers=auth("operator")).json()["state"] == []


def test_database_cannot_be_reopened_by_a_different_site(secured_app, monkeypatch):
    secured_app()
    monkeypatch.setenv("NOID_ACCESS_JSON", json.dumps({**ACCESS, "site": "another"}))
    with pytest.raises(ValueError, match="bound"):
        secured_app()


def test_operations_page_loads_and_data_requires_operator(secured_app):
    with TestClient(secured_app()) as client:
        page = client.get("/operacao")
        assert page.status_code == 200 and "token-dialog" in page.text
        assert client.get("/api/operations").status_code == 401
        assert client.get("/api/operations", headers=auth("suricata")).status_code in (401, 403)
        assert client.get("/api/operations", headers=auth("operator")).status_code == 200
