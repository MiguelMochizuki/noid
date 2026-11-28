"""HTTP regression for durable manual approval refusals."""

from fastapi.testclient import TestClient

from test_safe_pause import post_alert
from test_secured_worker import auth, secured_app


def test_paused_manual_approval_refusal_is_committed(secured_app, monkeypatch):
    monkeypatch.setenv("NOID_CONNECTOR", "sim")
    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")
    operator = auth("operator")

    with TestClient(secured_app()) as client:
        incident_id = post_alert(client)["incident_id"]
        incident_url = f"/api/incidents/{incident_id}"

        response = client.post(f"{incident_url}/approve",
                               json={"operator": "spoofed"},
                               headers=operator)
        assert response.status_code == 409, response.text

        detail = client.get(incident_url, headers=operator).json()
        assert detail["incident"]["status"] == "open"
        assert detail["approvals"] == []
        assert detail["actions"] == []

        audit_response = client.get("/api/audit", headers=operator)
        assert audit_response.status_code == 200, audit_response.text
        refusal, = [row for row in audit_response.json()
                    if row["event"] == "approval_refused"]
        assert refusal["actor"] == "operator-01"
        assert refusal["entity"] == "incident"
        assert refusal["entity_id"] == str(incident_id)
        assert refusal["detail"] == response.json()["detail"]
