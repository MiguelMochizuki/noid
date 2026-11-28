"""Correlacao: identidade temporal, IP reutilizado, IP repetido entre
segmentos, identidade ambigua e origem desconhecida."""

from datetime import datetime

from sqlalchemy import func, select

from noid.correlate import resolve_asset
from noid.db import assets, incident_evidence, incidents
from tests.conftest import FIXTURES
from noid.db import session
from noid.ingest import load_dhcp, load_inventory


def _incidents(conn):
    rows = conn.execute(
        select(incidents, assets.c.name.label("asset_name"))
        .outerjoin(assets, incidents.c.asset_id == assets.c.id)
        .order_by(incidents.c.id)).all()
    return rows


def test_incidents_created(replayed):
    with replayed.connect() as conn:
        rows = _incidents(conn)
    assert len(rows) == 8


def test_same_ip_different_times_maps_to_different_assets(replayed):
    """IP 10.20.30.42: alerta as 09:30 = printer-01; as 11:00 = cam-02."""
    with replayed.connect() as conn:
        rows = _incidents(conn)
        by_ip = [r for r in rows if r.src_ip == "10.20.30.42"]
        assert len(by_ip) == 2
        names = {r.asset_name for r in by_ip}
        assert names == {"printer-01", "cam-02"}


def test_same_ip_different_segments_maps_to_different_assets(replayed):
    """10.0.50.7 existe em iot-cam (cam-07) e corp-user (ws-07)."""
    with replayed.connect() as conn:
        rows = _incidents(conn)
        by_ip = [r for r in rows if r.src_ip == "10.0.50.7"]
        assert len(by_ip) == 2
        pairs = {(r.asset_name, r.segment) for r in by_ip}
        assert pairs == {("cam-07", "iot-cam"), ("ws-07", "corp-user")}


def test_duplicate_event_does_not_duplicate_evidence(replayed):
    with replayed.connect() as conn:
        rows = _incidents(conn)
        cam01 = next(r for r in rows if r.asset_name == "cam-01")
        n = conn.execute(
            select(func.count()).select_from(incident_evidence)
            .where(incident_evidence.c.incident_id == cam01.id)).scalar()
        assert n == 2   # 3 alertas no replay, 1 duplicado


def test_ambiguous_identity_goes_to_review(replayed):
    """10.20.30.55: inventario diz tablet-01, DHCP diz cam-03."""
    with replayed.connect() as conn:
        rows = _incidents(conn)
        amb = next(r for r in rows if r.src_ip == "10.20.30.55")
        assert amb.needs_review is True
        assert amb.asset_id is None
        assert "ambigua" in amb.review_reason
        assert "tablet-01" in amb.review_reason
        assert "cam-03" in amb.review_reason


def test_unknown_ip_goes_to_review(replayed):
    with replayed.connect() as conn:
        rows = _incidents(conn)
        unk = next(r for r in rows if r.src_ip == "10.20.30.77")
        assert unk.needs_review is True
        assert unk.asset_id is None


def test_protected_asset_incident_opens_but_flags(replayed):
    with replayed.connect() as conn:
        rows = _incidents(conn)
        plc = next(r for r in rows if r.asset_name == "plc-01")
        assert plc.needs_review is False   # deteccao ok; contencao e barrada


def test_resolve_asset_temporal(engine):
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
        load_dhcp(conn, FIXTURES / "dhcp-leases.jsonl")

        r1 = resolve_asset(conn, "10.20.30.42", "iot-cam",
                           datetime(2026, 11, 28, 9, 30))
        assert r1.kind == "resolved" and r1.asset_name == "printer-01"

        r2 = resolve_asset(conn, "10.20.30.42", "iot-cam",
                           datetime(2026, 11, 28, 11, 0))
        assert r2.kind == "resolved" and r2.asset_name == "cam-02"

        r3 = resolve_asset(conn, "10.20.30.42", "corp-user",
                           datetime(2026, 11, 28, 11, 0))
        assert r3.kind == "unknown"
