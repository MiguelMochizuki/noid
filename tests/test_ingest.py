"""Ingestao: dedup por (source, source_event_id), filtros e bindings."""

from sqlalchemy import func, select

from noid.db import bindings, observations, session
from noid.ingest import load_dhcp, load_eve, load_inventory
from tests.conftest import FIXTURES


def test_replay_counts(engine):
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
        n = load_dhcp(conn, FIXTURES / "dhcp-leases.jsonl")
        assert n == 6
        result = load_eve(conn, FIXTURES / "eve-replay.jsonl")
        assert result.received == 11
        assert result.ingested == 9          # 11 linhas - 1 dup - 1 flow
        assert result.deduplicated == 1
        assert result.skipped == 1           # event_type flow
        assert not result.errors


def test_replay_is_idempotent(engine):
    for _ in range(2):
        with session(engine) as conn:
            load_eve(conn, FIXTURES / "eve-replay.jsonl")
    with engine.connect() as conn:
        total = conn.execute(
            select(func.count()).select_from(observations)).scalar()
    assert total == 9


def test_temporal_bindings(engine):
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
        load_dhcp(conn, FIXTURES / "dhcp-leases.jsonl")
        rows = conn.execute(
            select(bindings).where(bindings.c.ip == "10.20.30.42")
            .order_by(bindings.c.valid_from)).all()
        assert len(rows) == 2
        assert rows[0].valid_to is not None   # printer-01 expirou
        assert rows[1].valid_to is None       # cam-02 segue ativa
