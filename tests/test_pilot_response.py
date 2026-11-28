from noid.pilot_response import response_evidence


def test_response_projects_scoped_evidence_without_claiming_traffic_effect():
    payload = {
        "incident": {"id": 7},
        "approvals": [
            {"id": 10, "incident_id": 7, "operator": "ana", "idempotency_key": "internal"},
            {"id": 20, "incident_id": 8, "operator": "bia"},
        ],
        "actions": [
            {"id": 11, "incident_id": 7, "kind": "contain", "status": "verified",
             "approval_id": 10, "observed_state": '[{"rule_id": "rule-1"}]'},
            {"id": 12, "incident_id": 7, "kind": "revert", "status": "reverted",
             "reverts_action_id": 11, "observed_state": "[]"},
            {"id": 13, "incident_id": 7, "kind": "contain", "status": "indeterminate"},
            {"id": 14, "incident_id": 7, "kind": "contain", "status": "failed",
             "observed_state": "{}"},
            {"id": 21, "incident_id": 8, "kind": "contain", "status": "verified"},
        ],
        "action_events": [
            {"id": 1, "action_id": 11, "event": "verified"},
            {"id": 2, "action_id": 12, "event": "reverted"},
            {"id": 3, "action_id": 21, "event": "verified"},
        ],
        "audit": [
            {"id": 1, "entity": "incident", "entity_id": "7", "actor": "ana"},
            {"id": 2, "entity": "approval", "entity_id": "10", "actor": "ana"},
            {"id": 3, "entity": "action", "entity_id": "12", "actor": "ana"},
            {"id": 4, "entity": "incident", "entity_id": "8", "actor": "bia"},
            {"id": 5, "entity": "approval", "entity_id": "20", "actor": "bia"},
            {"id": 6, "entity": "action", "entity_id": "21", "actor": "bia"},
        ],
    }
    report = response_evidence(payload)

    assert report["approvals"] == [{"id": 10, "incident_id": 7, "operator": "ana"}]
    assert [row["id"] for row in report["action_events"]] == [1, 2]
    assert [row["id"] for row in report["audit"]] == [1, 2, 3]
    contained, reverted, pending, invalid = report["actions"]
    assert contained["connector_observation"] == {
        "status": "recorded", "rules": [{"rule_id": "rule-1"}],
    }
    assert reverted["connector_observation"] == {"status": "recorded", "rules": []}
    assert reverted["reverts_action_id"] == contained["id"]
    assert pending["connector_observation"]["status"] == "pending"
    assert invalid["connector_observation"]["status"] == "invalid"
    assert pending["status"] == "indeterminate"
    assert report["traffic_effect"]["status"] == "pending"
