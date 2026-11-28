"""HTTP contract for sensor ingestion and device inventory."""

import pytest
from fastapi.testclient import TestClient

from noid.api import create_app
from noid.db import session
from noid.ingest import load_dhcp, load_inventory

from conftest import FIXTURES


@pytest.fixture()
def ingress_client(engine):
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
        load_dhcp(conn, FIXTURES / "dhcp-leases.jsonl")
    return TestClient(create_app(engine))


@pytest.fixture()
def eve_alert():
    return {
        "event_type": "alert",
        "timestamp": "2026-11-28T09:00:00Z",
        "segment": "iot-cam",
        "src_ip": "10.20.30.41",
        "dest_ip": "203.0.113.9",
        "dest_port": 4444,
        "proto": "TCP",
        "flow_id": 1001,
        "alert": {
            "signature": "Synthetic lab alert",
            "signature_id": 2027001,
            "severity": 1,
        },
    }


def test_suricata_alert_correlates_to_device_and_retry_is_idempotent(
    ingress_client, eve_alert
):
    response = ingress_client.get("/api/devices")
    assert response.status_code == 200
    devices = response.json()
    camera = next(device for device in devices if device["name"] == "cam-01")

    response = ingress_client.post("/api/events/suricata", json=eve_alert)
    assert response.status_code == 201
    assert response.json()["status"] == "ingested"

    response = ingress_client.post("/api/events/suricata", json=eve_alert)
    assert response.status_code == 200
    assert response.json()["status"] == "duplicate"

    response = ingress_client.get("/api/incidents")
    assert response.status_code == 200
    incident, = response.json()
    assert incident["asset_id"] == camera["id"]
    assert incident["src_ip"] == eve_alert["src_ip"]
    assert incident["segment"] == eve_alert["segment"]


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("timestamp", "2026-11-28T09:00:00"),
        ("src_ip", "not-an-ip"),
        ("segment", ""),
        ("alert", {}),
    ],
)
def test_suricata_rejects_invalid_alert_without_opening_incident(
    ingress_client, eve_alert, field, invalid_value
):
    eve_alert[field] = invalid_value
    response = ingress_client.post("/api/events/suricata", json=eve_alert)
    assert response.status_code == 422
    assert ingress_client.get("/api/incidents").json() == []


def test_devices_endpoint_returns_registered_inventory(ingress_client):
    response = ingress_client.get("/api/devices")
    assert response.status_code == 200
    devices = response.json()
    assert {"cam-01", "printer-01", "plc-01"} <= {
        device["name"] for device in devices
    }
    for device in devices:
        assert device.get("id") is not None
        assert {"credentials", "password", "token", "secret"}.isdisjoint(device)
