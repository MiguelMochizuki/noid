"""Investigacao agêntica: dossie, achados e recomendacao deterministica."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from noid.api import create_app
from noid.cli import main
from noid.db import assets, audit_log, incident_evidence, incidents, session
from noid.investigate import investigate, render_markdown, to_prompt_context


def _first_incident(conn, **where):
    q = select(incidents)
    for col, val in where.items():
        q = q.where(getattr(incidents.c, col) == val)
    return conn.execute(q.order_by(incidents.c.id)).first()


def test_investigate_builds_dossier(replayed):
    with session(replayed) as conn:
        inc = _first_incident(conn, needs_review=False)
        inv = investigate(conn, inc.id)
        assert inv.incident_id == inc.id
        assert inv.facts["profile"]["signature"] == inc.signature
        assert "identity" in inv.facts and "peers" in inv.facts
        assert inv.recommendation in ("contain", "investigate", "dismiss")
        assert inv.justification
        md = render_markdown(inv)
        assert f"incidente #{inc.id}" in md
        ctx = to_prompt_context(inv)
        assert "investigation" in ctx


def test_investigate_needs_review_recommends_investigate(replayed):
    with session(replayed) as conn:
        inc = _first_incident(conn, needs_review=True)
        inv = investigate(conn, inc.id)
        assert inv.recommendation == "investigate"
        assert any("identidade" in f.lower() for f in inv.findings)


def test_investigate_protected_asset_not_contained(replayed):
    with session(replayed) as conn:
        inc = conn.execute(
            select(incidents).join(
                assets, incidents.c.asset_id == assets.c.id)
            .where(assets.c.protected.is_(True))
            .order_by(incidents.c.id)).first()
        assert inc is not None
        inv = investigate(conn, inc.id)
        assert inv.recommendation == "investigate"
        assert any("protegido" in f for f in inv.findings)


def test_investigate_missing_raises(replayed):
    with session(replayed) as conn:
        with pytest.raises(KeyError):
            investigate(conn, 99999)


def test_investigation_endpoint(replayed):
    client = TestClient(create_app(replayed))
    with session(replayed) as conn:
        iid = _first_incident(conn).id
    r = client.get(f"/api/incidents/{iid}/investigation")
    assert r.status_code == 200
    body = r.json()
    assert body["incident_id"] == iid
    assert body["recommendation"]
    assert client.get("/api/incidents/99999/investigation").status_code == 404


@pytest.mark.parametrize("ip", ["10.0.50.7", "10.20.30.42"])
def test_investigation_evidence_excludes_other_assets_with_same_ip(replayed, ip):
    with replayed.connect() as conn:
        matching = conn.execute(
            select(incidents.c.id, incidents.c.asset_id).where(incidents.c.src_ip == ip)
        ).all()
        assert len({row.asset_id for row in matching}) == 2
        expected_refs = {
            row.id: set(conn.scalars(select(incident_evidence.c.observation_id).where(
                incident_evidence.c.incident_id == row.id
            )))
            for row in matching
        }

    with TestClient(create_app(replayed)) as client:
        for incident_id, expected in expected_refs.items():
            response = client.get(f"/api/incidents/{incident_id}/investigation")
            assert response.status_code == 200
            body = response.json()
            assert expected and set(body["evidence_refs"]) == expected
            assert body["facts"]["peers"]["same_actor_observations"] == len(expected)


def test_investigation_get_does_not_write_audit(replayed):
    count = select(func.count()).select_from(audit_log)
    with TestClient(create_app(replayed)) as client:
        with replayed.connect() as conn:
            before = conn.scalar(count)
        for _ in range(2):
            assert client.get("/api/incidents/1/investigation").status_code == 200
        with replayed.connect() as conn:
            assert conn.scalar(count) == before


def test_investigate_cli_reports_missing_incident(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("NOID_DATABASE_URL", f"sqlite:///{tmp_path / 'noid.db'}")
    assert main(["investigate", "99999"]) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err.strip() == "Incidente #99999 inexistente"
