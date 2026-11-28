"""HTTP regression for the incident scope of manual simulator approvals."""

import json
from unittest.mock import Mock

from fastapi.testclient import TestClient

from noid import actions
from noid.api import create_app


def test_manual_approval_key_replays_only_for_its_incident(replayed, monkeypatch):
    token = "test-operator-token-for-manual-approval"
    monkeypatch.setenv("NOID_ACCESS_JSON", json.dumps({
        "site": "lab",
        "suricata": {"sensor-01": "test-sensor-token-for-manual-approval"},
        "dhcp": {"dhcp-01": "test-dhcp-token-for-manual-approval"},
        "operator": {"operator-01": token},
    }))
    monkeypatch.setenv("NOID_CONNECTOR", "sim")
    monkeypatch.setenv("NOID_AUTO_REMEDIATE", "0")
    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "0")
    execute = Mock(wraps=actions.execute_contain)
    monkeypatch.setattr(actions, "execute_contain", execute)

    with TestClient(create_app(replayed), headers={"Authorization": f"Bearer {token}"}) as client:
        incidents = client.get(
            "/api/incidents", params={"status": "open", "needs_review": "false"},
        )
        assert incidents.status_code == 200, incidents.text
        first, second = [
            incident["id"] for incident in incidents.json() if incident["asset_id"] != 8
        ][:2]
        payload = {"idempotency_key": "shared-manual-approval-key", "ttl_seconds": 900}

        approved = client.post(f"/api/incidents/{first}/approve", json=payload)
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "verified"

        repeated = client.post(f"/api/incidents/{first}/approve", json=payload)
        assert repeated.status_code == 200, repeated.text
        assert repeated.json()["approval_id"] == approved.json()["approval_id"]
        assert repeated.json()["action_id"] == approved.json()["action_id"]
        first_detail = client.get(f"/api/incidents/{first}").json()
        assert len(first_detail["approvals"]) == len(first_detail["actions"]) == 1

        execute.reset_mock()
        conflicting = client.post(f"/api/incidents/{second}/approve", json=payload)
        assert conflicting.status_code == 409, conflicting.text
        execute.assert_not_called()
        second_detail = client.get(f"/api/incidents/{second}").json()
        assert second_detail["approvals"] == []
        assert second_detail["actions"] == []
        assert second_detail["incident"]["status"] == "open"
