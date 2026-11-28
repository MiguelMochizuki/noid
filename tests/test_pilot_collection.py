from datetime import datetime

import pytest

from noid.api import detail_payload
from noid.pilot_collection import collection_evidence


@pytest.mark.parametrize(
    ("incident_id", "identity", "review"),
    [(1, "resolved", False), (7, "ambiguous", True), (8, "unknown", True)],
)
def test_collection_projects_replayed_incident(replayed, incident_id, identity, review):
    with replayed.connect() as conn:
        payload = detail_payload(conn, incident_id)
    evidence = collection_evidence(payload)
    assessment = evidence["assessment"]
    assert assessment["incident_id"] == incident_id
    assert assessment["identity_status"] == identity
    assert assessment["needs_review"] is review
    assert bool(assessment["review_reason"]) is review
    assert assessment["rule_version"] == payload["incident"]["rule_version"]
    assert bool(assessment["asset_name"]) is not review
    for record, original in zip(evidence["observations"], payload["evidence"], strict=True):
        assert record["source_event_id"] == original["source_event_id"]
        assert record["site"] == original["site"]
        assert record["segment"] == original["segment"]
        assert datetime.fromisoformat(record["observed_at"]).utcoffset().total_seconds() == 0
        assert datetime.fromisoformat(record["received_at"]).utcoffset().total_seconds() == 0
        assert "raw" not in record


def test_collection_surfaces_missing_alert_metadata_and_assessment():
    evidence = collection_evidence({
        "incident": {"id": 12},
        "asset": None,
        "evidence": [{"id": 42, "source": "fixture"}],
    })
    assert any(row["control"] == "A.8.16" and "source_event_id" in row["detail"]
               for row in evidence["gaps"])
    assert any(row["control"] == "A.5.25" and "Motivo" in row["detail"]
               for row in evidence["gaps"])
