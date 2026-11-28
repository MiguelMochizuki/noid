"""Project persisted incident response records for a read-only pilot report."""

import json
from collections.abc import Mapping


def _connector_observation(snapshot: str | None) -> dict:
    if snapshot is None:
        return {"status": "pending", "rules": []}
    try:
        rules = json.loads(snapshot)
    except (TypeError, ValueError):
        return {"status": "invalid", "rules": []}
    if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
        return {"status": "invalid", "rules": []}
    return {"status": "recorded", "rules": rules}


def response_evidence(payload: dict) -> dict:
    """Return incident-scoped records and an independent traffic-effect gap.

    A successful connector read is evidence about its rule state only. The
    persisted response records contain no independent observations of traffic.
    """
    incident_id = payload["incident"]["id"]
    approvals = [
        {key: value for key, value in row.items() if key != "idempotency_key"}
        for row in payload.get("approvals", ())
        if row["incident_id"] == incident_id
    ]
    actions = [
        {
            **{key: value for key, value in row.items() if key != "observed_state"},
            "connector_observation": _connector_observation(row.get("observed_state")),
        }
        for row in payload.get("actions", ())
        if row["incident_id"] == incident_id
    ]
    action_ids = {row["id"] for row in actions}
    audit_entities = {
        ("incident", str(incident_id)),
        *(("action", str(action_id)) for action_id in action_ids),
        *(("approval", str(row["id"])) for row in approvals),
    }

    def belongs_to_incident(row: Mapping) -> bool:
        return (row["entity"], str(row["entity_id"])) in audit_entities

    return {
        "approvals": approvals,
        "actions": actions,
        "action_events": [
            dict(row) for row in payload.get("action_events", ())
            if row["action_id"] in action_ids
        ],
        "audit": [
            dict(row) for row in payload.get("audit", ())
            if belongs_to_incident(row)
        ],
        "traffic_effect": {
            "status": "pending",
            "reason": "Efeito no tráfego pendente de observação independente no segmento.",
        },
    }
