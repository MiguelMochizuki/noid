from pathlib import Path
from runpy import run_path

from sqlalchemy import func, select

from noid.db import actions, flows, incident_evidence, incidents, make_engine, session


def test_bank_demo_loads_and_replays_the_bundled_sample(tmp_path, monkeypatch):
    monkeypatch.setenv("NOID_DATABASE_URL", f"sqlite:///{tmp_path / 'bank.sqlite'}")
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    seed = run_path("scripts/seed-bank-demo.py")["seed"]

    initial = seed()
    assert initial["flows"] == {
        "received": 5382, "ingested": 5008, "deduplicated": 330, "skipped": 44,
    }
    assert initial["alerts"] == {"emitted": 16, "deduplicated": 0}

    repeated = seed()
    assert repeated["flows"]["ingested"] == 0
    assert repeated["alerts"]["emitted"] == 0

    engine = make_engine()
    try:
        with session(engine) as conn:
            assert conn.scalar(select(func.count()).select_from(flows)) == 5008
            rows = conn.execute(select(incidents.c.id, incidents.c.signature_id,
                                       incidents.c.status, incidents.c.asset_id)).all()
            assert len(rows) == 4
            assert all(signature == "9100012" and status == "open" and asset is not None
                       for _, signature, status, asset in rows)
            assert conn.scalar(select(func.count(func.distinct(incident_evidence.c.incident_id)))) == 4
            assert conn.scalar(select(func.count()).select_from(actions)) == 0
    finally:
        engine.dispose()
