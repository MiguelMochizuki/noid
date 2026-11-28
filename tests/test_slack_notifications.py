"""Slack SOC notifications: sanitized card, durable delivery, opt-in only.

Slack HTTP is always mocked (MockTransport); no real network. The worker and
the sender are exercised as the real background loops where practical.
"""

import json
from datetime import timedelta
from threading import Event, Lock, Thread
from time import monotonic, sleep

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from noid.api import create_app
from noid.connector import SimConnector
from noid.db import (
    audit_log,
    event_jobs,
    incidents,
    notification_deliveries,
    session,
    utcnow,
)
from noid.ingest import load_inventory
from noid.slack import SlackNotifier, drain_once
from noid.worker import run_worker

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
    "timestamp": "2020-01-01T09:00:00Z", "flow_id": 7001,
    "alert": {"signature": "Synthetic Slack test", "signature_id": 990021,
              "severity": 1},
}
TOKEN = "xoxb-test-token-for-qa-only"
NOTIFIER = SlackNotifier(channel="C0TEST", token=TOKEN,
                         detail_base="https://soc.lab/incidents")


def auth(role):
    return {"Authorization": "Bearer " + next(iter(ACCESS[role].values()))}


def enable_slack(monkeypatch, *, detail=True):
    monkeypatch.setenv("NOID_ACCESS_JSON", json.dumps(ACCESS))
    monkeypatch.setenv("NOID_SLACK_ENABLED", "1")
    monkeypatch.setenv("NOID_SLACK_CHANNEL", "C0TEST")
    monkeypatch.setenv("NOID_SLACK_BOT_TOKEN", TOKEN)
    if detail:
        monkeypatch.setenv("NOID_SLACK_DETAIL_URL", "https://soc.lab/incidents")


def slack_env_from_env():
    notifier = SlackNotifier.from_env()
    assert notifier is not None
    return notifier


def deliveries(engine):
    with engine.connect() as conn:
        return conn.execute(
            select(notification_deliveries)
            .order_by(notification_deliveries.c.id)).all()


def audits(engine, event=None):
    with engine.connect() as conn:
        rows = conn.execute(select(audit_log).order_by(audit_log.c.id)).all()
    return [r for r in rows if event is None or r.event == event]


def worker_until_processed(engine, event_id):
    """Run the real worker loop until the persisted job completes."""
    stop = Event()
    thread = Thread(target=run_worker, daemon=True,
                    args=(engine, Lock(), None, stop, SimConnector,
                          SlackNotifier.from_env()))
    thread.start()
    try:
        deadline = monotonic() + 4
        while monotonic() < deadline:
            with engine.connect() as conn:
                job = conn.execute(select(event_jobs).where(
                    event_jobs.c.observation_id == event_id)).one()
            if job.completed_at is not None:
                return job
            sleep(0.03)
        pytest.fail(f"Worker did not process event {event_id}")
    finally:
        stop.set()
        thread.join(5)


def mock_client(handler, requests):
    def capture(request):
        requests.append(request)
        return handler(request)
    return httpx.Client(transport=httpx.MockTransport(capture))


def ok_response(ts="1700000000.000001"):
    return httpx.Response(200, json={
        "ok": True, "ts": ts, "channel": "C0TEST"})


def test_disabled_by_default(engine, monkeypatch):
    monkeypatch.setenv("NOID_ACCESS_JSON", json.dumps(ACCESS))
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
    client = TestClient(create_app(engine))
    client.post("/api/device-observations/dhcp", json=LEASE, headers=auth("dhcp"))
    posted = client.post("/api/events/suricata", json=ALERT,
                         headers=auth("suricata"))
    assert posted.status_code == 201, posted.text
    worker_until_processed(engine, posted.json()["event_id"])
    assert deliveries(engine) == []
    assert audits(engine, "slack_notification_enqueued") == []


def test_incident_open_enqueues_and_sender_posts_sanitized_card(
        engine, monkeypatch):
    enable_slack(monkeypatch)
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
    client = TestClient(create_app(engine))  # no lifespan: worker stopped
    assert client.post("/api/device-observations/dhcp", json=LEASE,
                       headers=auth("dhcp")).status_code == 201
    posted = client.post("/api/events/suricata", json=ALERT,
                         headers=auth("suricata"))
    assert posted.status_code == 201, posted.text

    job = worker_until_processed(engine, posted.json()["event_id"])
    incident_id = job.incident_id
    pending, = deliveries(engine)
    assert pending.status == "pending"
    assert pending.incident_id == incident_id
    assert pending.channel == "C0TEST"
    assert audits(engine, "slack_notification_enqueued")

    requests = []
    client_http = mock_client(lambda req: ok_response(), requests)
    assert drain_once(engine, slack_env_from_env(), client_http) == 1
    assert drain_once(engine, slack_env_from_env(), client_http) == 0

    sent, = deliveries(engine)
    assert sent.status == "sent"
    assert sent.channel == "C0TEST"
    assert sent.slack_ts == "1700000000.000001"

    request, = requests
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"
    card = json.loads(request.content)
    blob = json.dumps(card)
    assert card["channel"] == "C0TEST"
    assert f"#{incident_id}" in card["text"]
    # Allowlist only: no IP, hostname, asset, evidence or signature.
    for leaked in ("10.20.30.41", "cam-01", "Synthetic Slack test",
                   "990021", "203.0.113"):
        assert leaked not in blob
    button, = card["blocks"][-1]["elements"]
    assert button["url"] == f"https://soc.lab/incidents/{incident_id}"

    sent_audit = client.get("/api/audit", headers=auth("operator")).json()
    entry, = [r for r in sent_audit
              if r["event"] == "slack_notification_sent"]
    assert entry["entity"] == "incident"
    assert entry["entity_id"] == str(incident_id)
    assert "C0TEST" in entry["detail"]
    assert TOKEN not in json.dumps(sent_audit)


def test_replay_and_secondary_evidence_do_not_duplicate_delivery(
        engine, monkeypatch):
    enable_slack(monkeypatch, detail=False)
    monkeypatch.delenv("NOID_SLACK_DETAIL_URL", raising=False)
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
    client = TestClient(create_app(engine))
    client.post("/api/device-observations/dhcp", json=LEASE, headers=auth("dhcp"))
    first = client.post("/api/events/suricata", json=ALERT,
                        headers=auth("suricata"))
    duplicate = client.post("/api/events/suricata", json=ALERT,
                            headers=auth("suricata"))
    assert duplicate.status_code == 200
    second = client.post("/api/events/suricata", json={
        **ALERT, "flow_id": 7002, "timestamp": "2020-01-01T09:05:00Z",
    }, headers=auth("suricata"))
    assert second.status_code == 201

    job = worker_until_processed(engine, first.json()["event_id"])
    job2 = worker_until_processed(engine, second.json()["event_id"])
    assert job2.incident_id == job.incident_id  # evidence on same incident

    pending, = deliveries(engine)
    assert pending.incident_id == job.incident_id
    assert len(audits(engine, "slack_notification_enqueued")) == 1


def test_failed_incident_transaction_enqueues_nothing(engine, monkeypatch):
    enable_slack(monkeypatch, detail=False)
    monkeypatch.delenv("NOID_SLACK_DETAIL_URL", raising=False)
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
    client = TestClient(create_app(engine))
    client.post("/api/device-observations/dhcp", json=LEASE, headers=auth("dhcp"))
    posted = client.post("/api/events/suricata", json=ALERT,
                         headers=auth("suricata"))

    from noid.correlate import attach_observation

    def fail_after_enqueue(*args):
        attach_observation(*args)
        raise RuntimeError("forced rollback")

    monkeypatch.setattr("noid.worker.attach_observation", fail_after_enqueue)
    stop = Event()
    thread = Thread(target=run_worker, daemon=True,
                    args=(engine, Lock(), None, stop, SimConnector,
                          SlackNotifier.from_env()))
    thread.start()
    deadline = monotonic() + 4
    try:
        while monotonic() < deadline:
            with engine.connect() as conn:
                job = conn.execute(select(event_jobs).where(
                    event_jobs.c.observation_id ==
                    posted.json()["event_id"])).one()
            if job.attempts >= 1:
                break
            sleep(0.03)
    finally:
        stop.set()
        thread.join(5)
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(
            incidents)).scalar_one() == 0
    assert deliveries(engine) == []


def test_retry_after_429_is_honored(engine):
    requests = []
    calls = iter([
        httpx.Response(429, headers={"Retry-After": "30"}),
        ok_response(),
    ])
    http = mock_client(lambda req: next(calls), requests)

    with session(engine) as conn:
        conn.execute(incidents.insert().values(
            subject_key="unknown:iot-cam:10.0.0.9", segment="iot-cam",
            src_ip="10.0.0.9", signature="s", signature_id="1",
            status="open", priority="high", reason="",
            window_start=utcnow(), window_end=utcnow(), opened_at=utcnow()))
        incident_id = conn.execute(select(incidents.c.id)).scalar_one()
        conn.execute(notification_deliveries.insert().values(
            incident_id=incident_id, channel="C0TEST", status="pending",
            created_at=utcnow()))

    assert drain_once(engine, NOTIFIER, http) == 1
    retry, = deliveries(engine)
    assert retry.status == "pending"
    assert retry.last_error == "http_429"
    assert retry.next_attempt_at > utcnow() + timedelta(seconds=20)
    assert audits(engine, "slack_notification_retry")

    with session(engine) as conn:
        conn.execute(update(notification_deliveries).values(
            next_attempt_at=utcnow()))
    assert drain_once(engine, NOTIFIER, http) == 1
    sent, = deliveries(engine)
    assert sent.status == "sent" and sent.slack_ts == "1700000000.000001"
    assert len(requests) == 2


def test_timeout_is_indeterminate_and_never_resent(engine):
    requests = []

    def handler(request):
        raise httpx.ReadTimeout("simulated timeout")

    http = mock_client(handler, requests)
    with session(engine) as conn:
        conn.execute(incidents.insert().values(
            subject_key="unknown:iot-cam:10.0.0.8", segment="iot-cam",
            src_ip="10.0.0.8", signature="s", signature_id="1",
            status="open", priority="medium", reason="",
            window_start=utcnow(), window_end=utcnow(), opened_at=utcnow()))
        incident_id = conn.execute(select(incidents.c.id)).scalar_one()
        conn.execute(notification_deliveries.insert().values(
            incident_id=incident_id, channel="C0TEST", status="pending",
            created_at=utcnow()))

    assert drain_once(engine, NOTIFIER, http) == 1
    job, = deliveries(engine)
    assert job.status == "indeterminate"
    assert job.last_error == "request_timeout"
    assert audits(engine, "slack_notification_indeterminate")
    # No automatic resend: nothing pending to claim.
    assert drain_once(engine, NOTIFIER, http) == 0
    assert len(requests) == 1


def test_definitive_slack_error_marks_failed(engine):
    http = mock_client(lambda req: httpx.Response(
        200, json={"ok": False, "error": "channel_not_found"}), [])
    with session(engine) as conn:
        conn.execute(incidents.insert().values(
            subject_key="unknown:iot-cam:10.0.0.7", segment="iot-cam",
            src_ip="10.0.0.7", signature="s", signature_id="1",
            status="open", priority="low", reason="",
            window_start=utcnow(), window_end=utcnow(), opened_at=utcnow()))
        incident_id = conn.execute(select(incidents.c.id)).scalar_one()
        conn.execute(notification_deliveries.insert().values(
            incident_id=incident_id, channel="C0TEST", status="pending",
            created_at=utcnow()))
    assert drain_once(engine, NOTIFIER, http) == 1
    job, = deliveries(engine)
    assert job.status == "failed"
    assert job.last_error == "channel_not_found"


def test_abandoned_claim_recovers_as_indeterminate_without_resend(engine):
    requests = []
    http = mock_client(lambda req: ok_response(), requests)
    with session(engine) as conn:
        conn.execute(incidents.insert().values(
            subject_key="unknown:iot-cam:10.0.0.6", segment="iot-cam",
            src_ip="10.0.0.6", signature="s", signature_id="1",
            status="open", priority="low", reason="",
            window_start=utcnow(), window_end=utcnow(), opened_at=utcnow()))
        incident_id = conn.execute(select(incidents.c.id)).scalar_one()
        conn.execute(notification_deliveries.insert().values(
            incident_id=incident_id, channel="C0TEST", status="claimed",
            claimed_at=utcnow() - timedelta(seconds=3600), attempts=1,
            created_at=utcnow()))
    assert drain_once(engine, NOTIFIER, http) == 0
    job, = deliveries(engine)
    assert job.status == "indeterminate"
    assert job.last_error == "claim_expired"
    assert requests == []  # nothing was sent for the abandoned claim


def test_app_lifespan_delivers_fixture_to_slack(monkeypatch, tmp_path):
    from noid.db import init_db, make_engine
    from noid.slack import run_slack_sender

    enable_slack(monkeypatch, detail=False)
    monkeypatch.setenv("NOID_CONNECTOR", "sim")
    monkeypatch.delenv("NOID_AUTO_REMEDIATE", raising=False)
    requests = []

    def simulated_sender(db, notifier, stop):
        run_slack_sender(db, notifier, stop,
                         lambda: mock_client(lambda req: ok_response(), requests))

    monkeypatch.setattr("noid.api.run_slack_sender", simulated_sender)
    db = make_engine(f"sqlite:///{tmp_path / 'slack-e2e.db'}")
    init_db(db)
    fixture = json.loads((FIXTURES / "slack-alert.json").read_text())
    try:
        with TestClient(create_app(db)) as client:
            event = client.post("/api/events/suricata", json=fixture,
                                headers=auth("suricata"))
            assert event.status_code == 201
            event_id = event.json()["event_id"]
            deadline = monotonic() + 5
            while monotonic() < deadline:
                audit = client.get("/api/audit", headers=auth("operator")).json()
                if sent := next((row for row in audit
                                 if row["event"] == "slack_notification_sent"), None):
                    break
                sleep(0.05)
            else:
                pytest.fail("Slack delivery did not complete")
            processed = client.get(f"/api/events/{event_id}",
                                   headers=auth("operator")).json()
            assert processed["status"] == "processed"
            incident_id = processed["incident_id"]
            assert sent["entity_id"] == str(incident_id)
            duplicate = client.post("/api/events/suricata", json=fixture,
                                    headers=auth("suricata"))
            assert duplicate.status_code == 200
            assert duplicate.json()["event_id"] == event_id

        request, = requests
        assert str(request.url) == "https://slack.com/api/chat.postMessage"
        assert f"#{incident_id}" in json.loads(request.content)["text"]
        delivery, = deliveries(db)
        assert (delivery.status, delivery.channel, delivery.slack_ts) == (
            "sent", "C0TEST", "1700000000.000001")
    finally:
        db.dispose()


@pytest.mark.parametrize("response", [
    httpx.Response(503),
    httpx.Response(200, json={"ok": True, "channel": "COTHER", "ts": "1.1"}),
    httpx.Response(200, json={"ok": True, "channel": "C0TEST"}),
])
def test_unconfirmed_slack_responses_are_indeterminate(response):
    from noid.slack import send_card

    with mock_client(lambda req: response, []) as client:
        assert send_card(NOTIFIER, client, {}).kind == "indeterminate"


def test_channel_waits_when_last_429_exhausts_retries(engine):
    from noid.slack import MAX_ATTEMPTS, claim_next

    with session(engine) as conn:
        for incident_id in (1, 2):
            conn.execute(incidents.insert().values(
                id=incident_id, subject_key=f"asset:{incident_id}", segment="lab",
                src_ip=f"10.0.0.{incident_id}", signature="synthetic",
                signature_id="1", status="open", priority="low",
                window_start=utcnow(), window_end=utcnow(), opened_at=utcnow()))
            conn.execute(notification_deliveries.insert().values(
                incident_id=incident_id, channel=NOTIFIER.channel, status="pending",
                attempts=MAX_ATTEMPTS - 1 if incident_id == 1 else 0,
                created_at=utcnow()))

    requests = []

    def rate_limited(_request):
        with session(engine) as conn:
            assert claim_next(conn, NOTIFIER.channel) is None
        return httpx.Response(429, headers={"Retry-After": "30"})

    with mock_client(rate_limited, requests) as client:
        assert drain_once(engine, NOTIFIER, client) == 1
        exhausted, pending = deliveries(engine)
        assert exhausted.status == "failed"
        assert exhausted.next_attempt_at > utcnow()
        assert pending.status == "pending"
        assert drain_once(engine, NOTIFIER, client) == 0
    assert len(requests) == 1


@pytest.mark.parametrize("exception", [
    httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout,
])
def test_pre_send_errors_can_be_retried(exception):
    from noid.slack import send_card

    def fail_before_send(_request):
        raise exception("test")

    with mock_client(fail_before_send, []) as client:
        outcome = send_card(NOTIFIER, client, {})
    assert outcome.kind == "retry"
    assert outcome.detail == "connection_unavailable"


@pytest.mark.parametrize("token", ["xoxp-user-token-for-qa", "xoxb-test\x1bTOKEN"])
def test_slack_requires_bot_token_without_echoing_invalid_value(monkeypatch, token):
    enable_slack(monkeypatch)
    monkeypatch.setenv("NOID_SLACK_BOT_TOKEN", token)
    with pytest.raises(ValueError) as exc:
        SlackNotifier.from_env()
    assert str(exc.value) == "Invalid NOID_SLACK_BOT_TOKEN"
    assert TOKEN not in repr(NOTIFIER)
