"""End-to-end sensor ingestion and simulated remediation via HTTP."""

import re
from collections import Counter
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from noid.api import create_app
from noid.connector import set_knob
from noid.db import bindings, session
from noid.ingest import load_inventory

from conftest import FIXTURES


class OfflineDossier(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = Counter()
        self.links = []
        self.in_style = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        assert tag not in {"base", "embed", "form", "frame", "iframe", "link",
                           "object", "script"}, f"Unexpected <{tag}> in offline HTML"
        assert not attributes.keys() & {
            "action", "background", "data", "formaction", "ping", "poster",
            "src", "srcset", "xlink:href",
        }, f"Resource reference on <{tag}>"
        assert (attributes.get("http-equiv") or "").lower() != "refresh"
        self.check_css(attributes.get("style") or "")
        self.in_style = tag == "style"
        if "id" in attributes:
            self.ids[attributes["id"]] += 1
        if "href" in attributes:
            href = attributes["href"] or ""
            assert tag == "a" and href.startswith("#") and len(href) > 1, href
            self.links.append(href[1:])

    def handle_endtag(self, tag):
        if tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if self.in_style:
            self.check_css(data)

    @staticmethod
    def check_css(css):
        assert not re.search(r"@import\b|\burl\s*\(", css, re.IGNORECASE)


@pytest.fixture
def make_client(engine, monkeypatch):
    for key in (
        "NOID_AUTO_REMEDIATE",
        "NOID_AUTO_REMEDIATE_DEVICE",
        "NOID_AUTO_REMEDIATE_SIGNATURE",
    ):
        monkeypatch.delenv(key, raising=False)
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")

    def create(device=None, signature=None):
        if device is not None:
            monkeypatch.setenv("NOID_AUTO_REMEDIATE", "1")
            monkeypatch.setenv("NOID_AUTO_REMEDIATE_DEVICE", device)
            monkeypatch.setenv("NOID_AUTO_REMEDIATE_SIGNATURE", signature)
        return TestClient(create_app(engine))

    return create


@pytest.fixture
def client(make_client):
    with make_client() as test_client:
        yield test_client


@pytest.fixture
def lease():
    return {
        "asset": "cam-01",
        "mac": "02:00:5e:10:00:41",
        "segment": "iot-cam",
        "ip": "10.20.30.41",
        "valid_from": "2020-01-01T08:00:00Z",
    }


@pytest.fixture
def alert(lease):
    return {
        "event_type": "alert",
        "site": "lab",
        "segment": lease["segment"],
        "src_ip": lease["ip"],
        "dest_ip": "203.0.113.9",
        "timestamp": "2020-01-01T09:00:00Z",
        "flow_id": 9001,
        "alert": {
            "signature": "Synthetic containment lifecycle",
            "signature_id": 990001,
            "severity": 1,
        },
    }


def post_lease(client, lease):
    response = client.post("/api/device-observations/dhcp", json=lease)
    assert response.status_code == 201, response.text


def connector_rules(client):
    response = client.get("/api/connector/state")
    assert response.status_code == 200, response.text
    state = response.json()
    assert state["simulated"] is True
    return state["state"]


def incident_detail(client):
    response = client.get("/api/incidents")
    assert response.status_code == 200, response.text
    incident, = response.json()
    response = client.get(f"/api/incidents/{incident['id']}")
    assert response.status_code == 200, response.text
    return response.json()


def test_default_ingests_lease_and_opens_incident_without_containment(
    client, lease, alert
):
    post_lease(client, lease)
    response = client.post("/api/events/suricata", json=alert)
    assert response.status_code == 201, response.text

    detail = incident_detail(client)
    assert detail["incident"]["status"] == "open"
    assert detail["asset"]["name"] == lease["asset"]
    assert detail["incident"]["src_ip"] == lease["ip"]
    evidence, = detail["evidence"]
    assert evidence["signature"] == alert["alert"]["signature"]
    assert detail["actions"] == []
    assert connector_rules(client) == []


def test_panel_opens_and_downloads_dossier_after_revert(client, engine, lease, alert):
    post_lease(client, lease)
    assert client.post("/api/events/suricata", json=alert).status_code == 201
    incident_id = incident_detail(client)["incident"]["id"]
    path = f"/incidents/{incident_id}"
    dossier = f"{path}/dossier"
    assert dossier not in client.get("/").text
    assert client.get(dossier).status_code == 409
    assert client.get("/incidents/0/dossier").status_code == 404

    panel = client.post(f"{path}/approve", data={"operator": "ana"})
    assert panel.status_code == 200
    assert dossier not in panel.text
    assert client.get(dossier).status_code == 409

    panel = client.post(f"{path}/revert", data={"operator": "ana"})
    assert panel.status_code == 200
    assert f"href='{dossier}'" in panel.text
    assert f"href='{dossier}?download=1'" in panel.text

    opened = client.get(dossier)
    downloaded = client.get(dossier, params={"download": 1})
    assert opened.status_code == downloaded.status_code == 200
    assert opened.headers["content-type"].startswith("text/html")
    filename = f'filename="noid-incidente-{incident_id}.html"'
    assert opened.headers["content-disposition"] == f"inline; {filename}"
    assert downloaded.headers["content-disposition"] == f"attachment; {filename}"
    assert opened.content == downloaded.content
    assert "<td>verified</td>" in opened.text
    assert "<td>reverted</td>" in opened.text
    assert "A.5.26" in opened.text

    offline = OfflineDossier()
    offline.feed(downloaded.text)
    offline.close()
    assert "obs-1" in offline.links
    assert {"timeline", "acao-1", "acao-2"} <= set(offline.links)
    assert any(target.startswith("log-") for target in offline.links)
    for target in offline.links:
        assert offline.ids[target] == 1, f"Missing or ambiguous target: #{target}"

    with session(engine) as conn:
        set_knob(conn, "fail_next", 1)
    panel = client.post(f"{path}/approve", data={"operator": "bia"})
    assert panel.status_code == 200
    assert incident_detail(client)["actions"][-1]["status"] == "failed"
    assert connector_rules(client) == []
    assert f"href='{dossier}'" in panel.text
    assert f"href='{dossier}?download=1'" in panel.text
    assert client.get(dossier).status_code == 200
    assert client.get(dossier, params={"download": 1}).status_code == 200

    panel = client.post(f"{path}/approve", data={"operator": "caio"})
    assert panel.status_code == 200
    assert incident_detail(client)["actions"][-1]["status"] == "verified"
    assert len(connector_rules(client)) == 1
    assert dossier not in panel.text
    assert client.get(dossier).status_code == 409
    assert client.get(dossier, params={"download": 1}).status_code == 409


def test_invalid_dhcp_leaves_no_binding_or_incident(client, engine, lease):
    with engine.connect() as conn:
        before = conn.execute(select(bindings).order_by(bindings.c.id)).all()

    response = client.post(
        "/api/device-observations/dhcp", json={**lease, "ip": "invalid-ip"}
    )
    assert response.status_code == 422, response.text

    with engine.connect() as conn:
        assert conn.execute(select(bindings).order_by(bindings.c.id)).all() == before
    assert client.get("/api/incidents").json() == []
    assert connector_rules(client) == []


def test_policy_contains_once_then_reverts_with_audit(make_client, lease, alert):
    with make_client(lease["asset"], alert["alert"]["signature"]) as client:
        post_lease(client, lease)
        response = client.post("/api/events/suricata", json=alert)
        assert response.status_code == 201, response.text

        detail = incident_detail(client)
        incident_id = detail["incident"]["id"]
        assert detail["incident"]["status"] == "contained"
        contain, = detail["actions"]
        assert contain["kind"] == "contain"
        assert contain["status"] == "verified"
        rule, = connector_rules(client)
        assert rule["rule_id"] == contain["connector_rule_id"]
        assert rule["ip"] == lease["ip"]
        assert rule["segment"] == lease["segment"]

        response = client.post("/api/events/suricata", json=alert)
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "duplicate"
        assert incident_detail(client) == detail
        assert connector_rules(client) == [rule]

        operator = "qa-operator"
        response = client.post(
            f"/api/incidents/{incident_id}/revert", json={"operator": operator}
        )
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "reverted"
        assert connector_rules(client) == []

        detail = incident_detail(client)
        assert detail["incident"]["status"] == "open"
        contain, revert = detail["actions"]
        assert contain["status"] == "reverted"
        assert revert["kind"] == "revert"
        assert revert["status"] == "reverted"
        assert revert["reverts_action_id"] == contain["id"]
        assert any(
            event["action_id"] == revert["id"] and event["event"] == "reverted"
            for event in detail["action_events"]
        )

        response = client.get("/api/audit")
        assert response.status_code == 200, response.text
        audit = {
            (event["actor"], event["event"], event["entity"], event["entity_id"])
            for event in response.json()
        }
        assert (
            "noid:auto-remediation", "approved", "approval", str(contain["approval_id"])
        ) in audit
        assert (operator, "revert_requested", "incident", str(incident_id)) in audit

        response = client.post("/api/events/suricata", json=alert)
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "duplicate"
        assert incident_detail(client) == detail
        assert connector_rules(client) == []


@pytest.mark.parametrize("identity", ["ambiguous", "protected"])
def test_policy_refuses_unsafe_identity(make_client, lease, alert, identity):
    alert["timestamp"] = "2026-11-28T09:00:00Z"
    if identity == "ambiguous":
        lease["ip"] = "10.20.30.55"  # Also assigned to tablet-01 in inventory.
        alert["src_ip"] = lease["ip"]
        device = lease["asset"]
    else:
        device = "plc-01"
        alert.update(src_ip="172.16.0.10", segment="ot-line")

    with make_client(device, alert["alert"]["signature"]) as client:
        if identity == "ambiguous":
            post_lease(client, lease)
        response = client.post("/api/events/suricata", json=alert)
        assert response.status_code == 201, response.text
        assert response.json()["remediation"]["status"] == "skipped"

        detail = incident_detail(client)
        assert detail["incident"]["status"] == "open"
        assert detail["actions"] == []
        if identity == "ambiguous":
            assert detail["asset"] is None
            assert detail["incident"]["needs_review"] is True
        else:
            assert detail["asset"]["name"] == device
            assert detail["asset"]["protected"] is True
        assert connector_rules(client) == []


def test_operator_reviews_latest_verified_action_once(make_client, lease, alert):
    with make_client(lease["asset"], alert["alert"]["signature"]) as client:
        post_lease(client, lease)
        result = client.post("/api/events/suricata", json=alert).json()
        incident_id = result["incident_id"]
        row, = client.get("/api/operations").json()["incidents"]
        assert row["action_status"] == "verified" and row["operator"] is None
        responsible = row["action_actor"]
        assert responsible
        path = f"/api/incidents/{incident_id}/review"
        payload = {"action_id": row["action_id"], "operator": "ana"}
        assert client.post(path, json=payload).json()["operator"] == "ana"
        assert client.post(path, json=payload).status_code == 200
        assert len(incident_detail(client)["reviews"]) == 1
        client.post(f"/api/incidents/{incident_id}/revert", json={"operator": "ana"}).raise_for_status()
        assert client.post(path, json=payload).status_code == 409
        row, = client.get("/api/operations").json()["incidents"]
        assert row["action_status"] == "reverted" and row["operator"] is None
        # A reversão não tem aprovação própria: o responsável é quem a pediu.
        assert responsible != "ana" and row["action_actor"] == "ana"


def test_operations_inbox_is_limited(make_client, lease, alert):
    with make_client(lease["asset"], alert["alert"]["signature"]) as client:
        post_lease(client, lease)
        for n in range(3):
            client.post("/api/events/suricata",
                        json={**alert, "flow_id": 9000 + n,
                              "alert": {**alert["alert"], "signature_id": 4200 + n}}).raise_for_status()
        rows = client.get("/api/operations").json()["incidents"]
        limited = client.get("/api/operations?limit=2").json()["incidents"]
        assert len(rows) == 3
        assert [r["id"] for r in limited] == [r["id"] for r in rows[:2]]
        assert client.get("/api/operations?limit=0").status_code == 422
