"""DHCP feed validation and persistence at the HTTP boundary."""

from threading import Lock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from noid.db import assets, bindings, session
from noid.dhcp_api import register_dhcp_routes

ROUTE = "/api/device-observations/dhcp"


@pytest.fixture
def dhcp_client(engine):
    app = FastAPI()
    register_dhcp_routes(app, engine, Lock())
    return TestClient(app)


@pytest.fixture
def lease():
    return {
        "mac": "AC:DE:48:00:11:22",
        "segment": "lab-iot",
        "ip": "192.0.2.10",
        "valid_from": "2026-11-28T08:00:00-03:00",
        "valid_until": "2026-11-28T12:00:00Z",
    }


def test_dhcp_persists_utc_lease_once(dhcp_client, engine, lease):
    response = dhcp_client.post(ROUTE, json=lease)
    assert (response.status_code, response.json()) == (201, {"status": "ingested"})
    response = dhcp_client.post(ROUTE, json=lease)
    assert (response.status_code, response.json()) == (200, {"status": "duplicate"})

    with session(engine) as conn:
        asset = conn.execute(select(assets)).one()
        binding = conn.execute(select(bindings)).one()
    assert asset.mac == lease["mac"].lower()
    assert binding.asset_id == asset.id
    assert binding.valid_from.isoformat() == "2026-11-28T11:00:00"
    assert binding.valid_to.isoformat() == "2026-11-28T12:00:00"
    assert binding.source == "dhcp"


@pytest.mark.parametrize("patch", [
    {"valid_from": "2026-11-28T08:00:00"},
    {"valid_until": "2026-11-28T10:00:00Z"},
    {"valid_to": "2026-11-28T13:00:00Z"},
    {"ip": "not-an-ip"},
    {"mac": None},
    {"protected": True},
    {"criticality": "high"},
])
def test_dhcp_rejects_invalid_observation(dhcp_client, engine, lease, patch):
    response = dhcp_client.post(ROUTE, json=lease | patch)
    assert response.status_code == 422
    with session(engine) as conn:
        assert conn.execute(select(bindings)).all() == []


def test_mac_matches_known_asset_and_conflicting_name_is_rejected(dhcp_client, engine, lease):
    with session(engine) as conn:
        result = conn.execute(assets.insert().values(
            name="camera", asset_type="camera", mac=lease["mac"], protected=True,
        ))
        asset_id = result.inserted_primary_key[0]

    assert dhcp_client.post(ROUTE, json=lease).status_code == 201
    assert dhcp_client.post(ROUTE, json=lease | {"asset": "other"}).status_code == 422
    with session(engine) as conn:
        asset = conn.execute(select(assets)).one()
        binding = conn.execute(select(bindings)).one()
    assert asset.protected
    assert binding.asset_id == asset_id
